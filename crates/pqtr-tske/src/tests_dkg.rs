//! Key generation against corrupt dealers and receivers, and what a
//! coalition's pooled view determines.
use crate::dkg::*;
use crate::field::*;
use crate::kem::*;
use crate::params::*;
use crate::release::*;
use crate::ring::*;
use crate::shamir::poly_eval;
use crate::sim::*;
use crate::tests::*;
use crate::validator::*;
use pqtr_core::keccak;
use std::sync::Arc;

fn rng(tag: &str) -> Xof {
    Xof::new(&[b"test-dkg", tag.as_bytes()])
}

/// Solve the square system a x = b over Z_q.
fn solve(mut a: Vec<Vec<u32>>, mut b: Vec<u32>) -> Vec<u32> {
    let m = b.len();
    for col in 0..m {
        let piv = (col..m).find(|&r| a[r][col] != 0).expect("singular");
        a.swap(col, piv);
        b.swap(col, piv);
        let inv_p = inv(a[col][col]);
        for r in 0..m {
            if r != col && a[r][col] != 0 {
                let factor = mul(a[r][col], inv_p);
                for c in col..m {
                    let t = mul(factor, a[col][c]);
                    a[r][c] = sub(a[r][c], t);
                }
                b[r] = sub(b[r], mul(factor, b[col]));
            }
        }
    }
    (0..m).map(|i| mul(b[i], inv(a[i][i]))).collect()
}

/// Question: can validators who pool everything they saw in generation learn
/// anything about a slot key beyond its public key?
///
/// For an honest dealer and a coalition of 2f receivers, this builds a second
/// dealing with a different secret that has the same public contribution
/// (t, v) and checks that every value the coalition sees is identical: its
/// shares, both phase-2 fingerprint polynomials, the release fingerprints
/// and the projection fingerprint.
/// The only parts of the view not compared are hashes of other receivers'
/// salted leaves. So the pooled view is a function of (t, v) and of
/// randomness independent of the key.
#[test]
fn pooled_view_of_2f_colluders_fits_every_key_with_the_same_public_key() {
    let world = World::new("privacy", 7, None, slots(1..3, &[0]));
    let setup = &world.setup;
    assert_eq!(setup.d, 2 * setup.f, "shares are dealt at degree 2f");
    let coalition: Vec<Seat> = vec![1, 3, 4, 6];
    assert_eq!(coalition.len(), 2 * setup.f);
    let dealer: Seat = 0;
    let real = Dealing::generate(setup, dealer, &mut rng("privacy-dealer"));
    let seed1 = keccak(&[b"any seed"]);
    let rho2: Vec<Vec<u32>> = (0..setup.slots.len())
        .map(|b| rng(&format!("rho2-{b}")).fq_vec(FP * KN))
        .collect();
    // The projection matrices and the challenges of phase 6, as some board
    // would fix them.
    let seed_signs = keccak(&[b"any sign seed"]);
    let mut public = Public {
        seed2: keccak(&[b"any second seed"]),
        seed_signs,
        projs: (0..setup.slots.len())
            .map(|b| Projection::derive(setup, &seed_signs, b, 0))
            .collect(),
        ..Public::default()
    };
    public.tie_challenges(setup);
    let deal = real.deal(setup, dealer, &seed1);
    let wg = deal_weights(setup, &deal_challenge(setup, &seed1, dealer, &deal));

    // L(Y) = prod over the coalition of (1 - Y / x_j): L(0) = 1, zero at
    // every coalition point, degree 2f.
    let w = setup.d + 1;
    let mut ell = vec![0u32; w];
    ell[0] = 1;
    for (deg, &j) in coalition.iter().enumerate() {
        let c = neg(inv(point(setup, j)));
        for i in (0..=deg).rev() {
            ell[i + 1] = add(ell[i + 1], mul(ell[i], c));
        }
    }
    let coords = setup.coords();
    let mut delta = vec![0u32; coords];
    let mut x = rng("privacy-delta");
    for b in 0..setup.slots.len() {
        let base = b * setup.slot_coords();
        // Any change of s, compensated in e, y, mu and z so that t, v and
        // the constant terms of the fingerprints stay put.
        let ds: PolyVec = (0..K)
            .map(|_| std::array::from_fn(|_| x.fq()))
            .collect();
        let a_ds = intt_vec(&mat_vec(&slot_matrix(&setup.slots[b]), &ntt_vec(&ds)));
        let de: Vec<u32> = flat(&a_ds).map(neg).collect();
        delta[base + OFF_S..base + OFF_S + KN].copy_from_slice(&flat(&ds).collect::<Vec<_>>());
        delta[base + OFF_E..base + OFF_E + KN].copy_from_slice(&de);
        let rdx = public.projs[b].apply(&delta[base..base + 2 * KN]);
        for r in 0..ROWS {
            delta[base + OFF_Y + r] = neg(rdx[r]);
        }
        let dmu = fp_dot(&rho2[b], &delta[base + OFF_S..base + OFF_S + KN]);
        for a in 0..FP {
            delta[base + OFF_MU + a] = neg(dmu[a]);
        }
        for a in 0..FP {
            let mut acc = 0;
            for c in 0..OFF_Z {
                acc = add(acc, mul(wg[a * coords + base + c], delta[base + c]));
            }
            delta[base + OFF_Z + a] = neg(acc);
        }
    }
    let mut coef = real.coef.clone();
    let mut shares = vec![0u32; setup.n * coords];
    for c in 0..coords {
        for l in 0..w {
            coef[c * w + l] = add(coef[c * w + l], mul(delta[c], ell[l]));
        }
        for j in 0..setup.n {
            shares[j * coords + c] = poly_eval(&coef[c * w..(c + 1) * w], point(setup, j as Seat));
        }
    }
    let other = Dealing {
        coef,
        shares,
        salts: real.salts.clone(),
        trees: vec![],
        slot_roots: real.slot_roots.clone(),
        tie_salts: real.tie_salts.clone(),
    };

    assert_ne!(
        real.secret(setup, 0).0,
        other.secret(setup, 0).0,
        "the two worlds have different keys"
    );
    let t = real.public_t(setup);
    assert_eq!(t, other.public_t(setup));
    let v = real.projection(setup, &public.projs, 0);
    assert_eq!(v, other.projection(setup, &public.projs, 0));
    assert_eq!(real.ties(setup, &public), other.ties(setup, &public));
    // The leaf of the phase-5 commitment that covers t and v is the same.
    assert_eq!(
        real.tie_leaves(setup, dealer, &public.seed_signs)[0],
        other.tie_leaves(setup, dealer, &public.seed_signs)[0]
    );
    // The phase-2 post is the same whatever the secret: it does not show t.
    let deal2 = other.deal(setup, dealer, &seed1);
    assert_eq!(deal.g, deal2.g);
    assert_eq!(
        real.fingerprints(setup, &rho2),
        other.fingerprints(setup, &rho2)
    );
    for &j in &coalition {
        let j = j as usize;
        assert_eq!(
            real.shares[j * coords..(j + 1) * coords],
            other.shares[j * coords..(j + 1) * coords]
        );
    }
    // One more receiver would tell the worlds apart.
    assert_ne!(
        real.shares[2 * coords..3 * coords],
        other.shares[2 * coords..3 * coords]
    );
}

/// 2f seats that hold their own key shares cannot open a slot; 2f+1 can.
/// With a dealer committee smaller than 2f+1 the threshold is the committee:
/// its members know every contribution.
#[test]
fn collusion_threshold_is_2f_plus_one_with_all_dealing_and_the_committee_size_otherwise() {
    let world = World::new("threshold", 7, None, slots(1..2, &[0]));
    let mut out = run_dkg(
        &world.setup,
        &world.keys,
        world.honest_except("threshold", &[]),
        &mut Silent,
        beacons("threshold"),
    )
    .unwrap();
    let pk = out.pool.public_key(0);
    let releases = release_all(&mut out, 0);
    assert_eq!(
        combine(&out.pool, 0, &releases[..4]),
        Err(CombineError::TooFew { valid: 4, need: 5 })
    );
    assert!(combine(&out.pool, 0, &releases[..5]).is_ok());
    assert_eq!(world.setup.privacy, 4);

    let committee: Vec<Seat> = vec![0, 2, 5];
    let world = World::new("committee", 7, Some(committee.clone()), slots(1..2, &[0]));
    assert_eq!(world.setup.privacy, 2);
    let mut vals = world.honest_except("committee", &[]);
    // What the three dealers know between them: their own secrets. The
    // signs they are added up with are public.
    let mut own = vec![];
    for v in vals.iter_mut().filter(|v| committee.contains(&v.seat)) {
        v.commit();
        own.push((
            v.seat,
            v.dealing.as_ref().unwrap().secret(&world.setup, 0).0,
        ));
    }
    let mut out = run_dkg(
        &world.setup,
        &world.keys,
        vals,
        &mut Silent,
        beacons("committee"),
    )
    .unwrap();
    let mut pooled = zero_vec(K);
    for (seat, s) in own {
        pooled = match out.pool.signs[0].negative(seat) {
            true => vec_sub(&pooled, &s),
            false => vec_add(&pooled, &s),
        };
    }
    let pk2 = out.pool.public_key(0);
    assert!(
        key_valid(&pk2, &pooled),
        "f+1 = 3 colluding dealers hold the key of a 3-dealer pool"
    );
    let releases = release_all(&mut out, 0);
    assert_eq!(combine(&out.pool, 0, &releases).unwrap(), pooled);
    assert!(!key_valid(&pk, &pooled));
}

fn aligned_secret(value: u32) -> impl Fn(usize) -> Option<Vec<u32>> {
    move |_| Some(vec![value; 2 * KN])
}

/// A dealer whose contribution is far too long cannot get it into a key: its
/// projection is over the bound whichever way it posts it, the dealer is
/// named, its contribution is opened and leaves the key, and the pool
/// completes in a second pass.
#[test]
fn an_oversized_contribution_is_named_and_leaves_the_key() {
    for variant in 0..4 {
        let world = World::new("oversized", 7, None, slots(1..2, &[0, 1]));
        let corrupt = [5, 6];
        let mut adv = Puppets::new(&world, "oversized", &corrupt);
        adv.before = Box::new(|phase, view, vals| {
            if phase == Phase::Commit {
                // Every coefficient 8: norm 8 * sqrt(2048) = 362, eight
                // times an honest contribution.
                let d = Dealing::generate_with(
                    view.setup,
                    6,
                    &mut rng("oversized"),
                    &aligned_secret(8),
                    &|_, _| None,
                    &|_, _| {},
                );
                puppet(vals, 6).dealing = Some(d);
            }
        });
        adv.after = Box::new(move |phase, view, vals, moves| {
            if phase == Phase::ShareCommit && (variant == 1 || variant == 2) {
                // Variants 1 and 2 will claim an all-zero projection, and
                // have to commit to it now.
                let t = puppet(vals, 6)
                    .dealing
                    .as_ref()
                    .unwrap()
                    .public_t(view.setup);
                let v = vec![vec![0i32; ROWS]; view.setup.slots.len()];
                commit_claim(moves, vals, view, 6, 0, &t, &v);
            }
            if phase != Phase::Fingerprint || variant == 0 {
                // Variant 0: post the true projection.
                return;
            }
            if variant == 3 {
                // Post nothing.
                moves.posts.retain(|p| p.from != 6);
                return;
            }
            // Variants 1 and 2: claim an all-zero projection.
            let Some(Body::Fingerprint { t, h, .. }) = body_of(moves, 6) else {
                unreachable!()
            };
            let d = puppet(vals, 6).dealing.as_ref().unwrap();
            let v = vec![vec![0i32; ROWS]; view.setup.slots.len()];
            let (wt, mut w) = d.ties(view.setup, view.public);
            if variant == 2 {
                // Make the public constant fit the claim; the receivers' points then do not.
                w[0] = proj_value(&view.public.cv, &v);
            }
            let open = claim_opening(vals, view, 6, 0, &t, &v);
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
        });
        let mut out = run_dkg(
            &world.setup,
            &world.keys,
            world.honest_except("oversized", &corrupt),
            &mut adv,
            beacons("oversized"),
        )
        .unwrap_or_else(|e| panic!("variant {variant}: {e:?}"));
        assert_eq!((out.passes, out.pool.named.clone()), (2, vec![6]));
        assert_eq!(out.pool.qualified, (0..6).collect::<Vec<Seat>>());
        assert_keys_are_signed_sums(&out, &[]);
        assert_honest_outcome(&world, &mut out, &corrupt);
        assert_eq!(out.faults.keys().collect::<Vec<_>>(), [&6]);
        let faults = &out.faults[&6];
        let over = [Fault::Oversized { slot: 0 }, Fault::Oversized { slot: 1 }];
        assert_eq!(faults[faults.len() - 2..], over);
        match variant {
            1 => assert_eq!(faults[0], Fault::ProjectionConstant),
            2 => assert!(matches!(faults[0], Fault::BadFingerprint { .. })),
            // Posted truthfully, or not at all and rebuilt.
            _ => assert_eq!(faults.len(), 2),
        }
    }
}

/// A false hint in a later pass. Seat 6 is named in the first pass, and in
/// the second seat 5 posts an all-zero projection: one it never committed
/// to, one it committed to in phase 5 with its true tie, and one it
/// committed to with a tie whose constant fits. Each is caught where the
/// first pass would catch it, the projection is rebuilt from the
/// receivers' openings, and the pool completes with seat 5 in the key.
#[test]
fn a_false_hint_in_a_later_pass_is_rebuilt() {
    for variant in 0..3 {
        let world = World::new("false-hint", 7, None, slots(1..2, &[0, 1]));
        let corrupt = [5, 6];
        let mut adv = Puppets::new(&world, "false-hint", &corrupt);
        adv.before = Box::new(|phase, view, vals| {
            if phase == Phase::Commit {
                let (none, keep) = (|_: usize, _: usize| None, |_: usize, _: &mut [u32]| {});
                let long = aligned_secret(8);
                let d = Dealing::generate_with(
                    view.setup,
                    6,
                    &mut rng("false-hint"),
                    &long,
                    &none,
                    &keep,
                );
                puppet(vals, 6).dealing = Some(d);
            }
        });
        adv.after = Box::new(move |phase, view, vals, moves| {
            let zero = vec![vec![0i32; ROWS]; view.setup.slots.len()];
            if phase == Phase::ShareCommit && variant > 0 {
                commit_claim(moves, vals, view, 5, 1, &[], &zero);
            }
            if phase == Phase::Fingerprint && variant > 0 {
                // Its first post opens the same commitment: the leaves are
                // those of the claim.
                let Some(Body::Fingerprint {
                    t,
                    wt,
                    h,
                    v,
                    w,
                    mut open,
                }) = body_of(moves, 5)
                else {
                    unreachable!()
                };
                open.leaves = claim_opening(vals, view, 5, 1, &[], &zero).leaves;
                repost(
                    moves,
                    vals,
                    5,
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
            if phase != Phase::Hint1 {
                return;
            }
            let Some(Body::Hint {
                pass,
                mut w,
                mut open,
                ..
            }) = body_of(moves, 5)
            else {
                unreachable!()
            };
            if variant > 0 {
                open = claim_opening(vals, view, 5, 1, &[], &zero);
            }
            if variant == 2 {
                w[0] = proj_value(&view.public.cv, &zero);
            }
            repost(
                moves,
                vals,
                5,
                Body::Hint {
                    pass,
                    v: zero,
                    w,
                    open,
                },
            );
        });
        let mut out = run_dkg(
            &world.setup,
            &world.keys,
            world.honest_except("false-hint", &corrupt),
            &mut adv,
            beacons("false-hint"),
        )
        .unwrap_or_else(|e| panic!("variant {variant}: {e:?}"));
        assert_eq!((out.passes, out.pool.named.clone()), (2, vec![6]));
        assert_eq!(out.rebuilt, vec![5], "variant {variant}");
        match variant {
            0 => assert_eq!(out.faults[&5], vec![Fault::TieCommitment]),
            1 => assert_eq!(out.faults[&5], vec![Fault::ProjectionConstant]),
            _ => assert!(matches!(out.faults[&5][0], Fault::BadFingerprint { .. })),
        }
        assert_eq!(out.pool.qualified, (0..6).collect::<Vec<Seat>>());
        assert_keys_are_signed_sums(&out, &[]);
        assert_honest_outcome(&world, &mut out, &corrupt);
    }
}

/// The audit's stall of every batch. With two masks, two colluding dealers
/// abandon a pool: seat 6's contribution is named in the first pass, seat 5's
/// second mask in the second. A committee that generates the next pool with
/// the same dealers is stalled the same way, every time (the control: three
/// attempts, three stalls). With the committee's fault record, persisted
/// through `pqtr_core::durable` before the next setup is made and read back
/// from it, the next pool deals without seats 5 and 6 and completes; the
/// record holds exactly the named seats.
#[test]
fn colluding_dealers_cannot_abandon_every_pool_in_turn() {
    use crate::faults::FaultRecord;
    use pqtr_core::durable::{MemStore, Name, Record, Store};
    #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
    struct Faults;
    impl Name for Faults {
        fn name(&self) -> String {
            "faults".into()
        }
        fn parse(name: &str) -> Option<Self> {
            (name == "faults").then_some(Faults)
        }
    }
    let (vks, keys) = roster(b"batches", 7);
    let corrupt = [5, 6];
    // One attempt at a pool with `dealers`; the colluders misbehave when they deal.
    let attempt = |pool: u32, dealers: Vec<Seat>| {
        let setup =
            Setup::below_target(9, 1, pool, vks.clone(), dealers, slots(1..2, &[0, 1]), 4, 2)
                .unwrap();
        let world = World {
            setup: Arc::new(setup),
            keys: keys.clone(),
        };
        let mut adv = Puppets::new(&world, "batches", &corrupt);
        adv.before = Box::new(|phase, view, vals| {
            if phase != Phase::Commit {
                return;
            }
            let wide = |_: usize, pass: usize| (pass == 1).then(|| vec![1500u32; ROWS]);
            let long = aligned_secret(8);
            let (none, keep) = (|_: usize, _: usize| None, |_: usize, _: &mut [u32]| {});
            if view.setup.dealers.contains(&6) {
                let d6 =
                    Dealing::generate_with(view.setup, 6, &mut rng("b-6"), &long, &none, &keep);
                puppet(vals, 6).dealing = Some(d6);
            }
            if view.setup.dealers.contains(&5) {
                let d5 =
                    Dealing::generate_with(view.setup, 5, &mut rng("b-5"), &|_| None, &wide, &keep);
                puppet(vals, 5).dealing = Some(d5);
            }
        });
        let honest = world.honest_except("batches", &corrupt);
        run_dkg(
            &world.setup,
            &world.keys,
            honest,
            &mut adv,
            beacons("batches"),
        )
    };
    // Without a record: every pool is abandoned.
    for pool in 0..3 {
        let gone = attempt(pool, (0..7).collect()).err().expect("abandoned");
        assert_eq!(gone.stall, Stall::Oversized, "pool {pool}");
    }
    // With the record.
    let disk = MemStore::<Faults>::new();
    let mut w = disk.clone();
    let mut record = FaultRecord::default();
    record.persist(&mut Record::new(&mut w, Faults)).unwrap();
    let mut done = None;
    for pool in 0..3 {
        let read = FaultRecord::decode(&disk.get(Faults).unwrap().unwrap()).unwrap();
        assert_eq!(read, record);
        match attempt(pool, read.dealers(7)) {
            Ok(out) => {
                done = Some((pool, out));
                break;
            }
            Err(gone) => {
                assert!(record.add(&gone.faults));
                record.persist(&mut Record::new(&mut w, Faults)).unwrap();
            }
        }
    }
    let (pool, out) = done.expect("a pool completes");
    assert_eq!(pool, 1);
    assert_eq!(
        record.excluded.iter().copied().collect::<Vec<Seat>>(),
        vec![5, 6]
    );
    assert_eq!(out.pool.qualified, (0..5).collect::<Vec<Seat>>());
    assert!(out.faults.is_empty());
    assert_eq!(FaultRecord::decode(&record.encode()), Some(record.clone()));
    assert_eq!(FaultRecord::decode(&record.encode()[..5]), None);
}

/// Corrupt dealers named one after the other each leave the key, and the
/// pool completes. Seat 6 commits a contribution eight times too long and
/// is named in the first pass. Seat 5 commits an honest contribution and a
/// second mask far too wide, which shows only when the second pass uses it,
/// and is named there. With three passes the third is clean and the keys
/// are those of the five honest dealers. With two the pool is lost, and
/// both seats are named.
#[test]
fn dealers_named_in_turn_leave_the_key_and_the_pool_completes() {
    for masks in [3, 2] {
        let (vks, keys) = roster(b"named", 7);
        let all = (0..7).collect();
        // Three passes are under the target: no public constructor makes
        // them, and the pass mechanism is run here on a setup only the
        // tests can build.
        let setup = Setup::below_target(9, 1, 0, vks, all, slots(1..2, &[0, 1]), 4, masks).unwrap();
        let world = World {
            setup: Arc::new(setup),
            keys,
        };
        let corrupt = [5, 6];
        let mut adv = Puppets::new(&world, "named", &corrupt);
        adv.before = Box::new(|phase, view, vals| {
            if phase == Phase::Commit {
                let wide = |_: usize, pass: usize| (pass == 1).then(|| vec![1500u32; ROWS]);
                let long = aligned_secret(8);
                let (none, keep) = (|_: usize, _: usize| None, |_: usize, _: &mut [u32]| {});
                let d6 =
                    Dealing::generate_with(view.setup, 6, &mut rng("named-6"), &long, &none, &keep);
                let d5 = Dealing::generate_with(
                    view.setup,
                    5,
                    &mut rng("named-5"),
                    &|_| None,
                    &wide,
                    &keep,
                );
                puppet(vals, 6).dealing = Some(d6);
                puppet(vals, 5).dealing = Some(d5);
            }
        });
        let result = run_dkg(
            &world.setup,
            &world.keys,
            world.honest_except("named", &corrupt),
            &mut adv,
            beacons("named"),
        );
        if masks == 2 {
            let gone = result
                .err()
                .expect("two passes, and a dealer named in each");
            assert_eq!(gone.stall, Stall::Oversized);
            assert_eq!(gone.faults.keys().collect::<Vec<_>>(), [&5, &6]);
            continue;
        }
        let mut out = result.unwrap();
        assert_eq!((out.passes, out.pool.named.clone()), (3, vec![6, 5]));
        assert_eq!(out.pool.qualified, (0..5).collect::<Vec<Seat>>());
        assert_eq!(out.faults.keys().collect::<Vec<_>>(), [&5, &6]);
        assert!(
            out.pool
                .correction
                .iter()
                .all(|c| c.iter().any(|&x| x != 0))
        );
        assert_keys_are_signed_sums(&out, &[]);
        assert_honest_outcome(&world, &mut out, &corrupt);
    }
    // The protocol has phases for one to three passes.
    let (vks, _) = roster(b"named", 7);
    for masks in [0, 4] {
        let all = (0..7).collect();
        let refused = Setup::with_masks(9, 1, 0, vks.clone(), all, slots(1..2, &[0]), 4, masks);
        assert_eq!(refused.err(), Some(SetupError::Masks));
    }
}

/// A setup is refused when a contribution with the hints of all its passes
/// is under the target on the pessimistic column. The table the refusal
/// reads is the estimator's output as `research/params.out` prints it.
#[test]
fn setup_refuses_a_pass_count_under_the_target() {
    let out = include_str!("../research/params.out");
    let parse_row = |prefix: &str, passes: usize, chosen: bool| -> ((f64, f64), (f64, f64)) {
        let head = format!(
            "{prefix}{passes} hint set{}, ",
            if passes > 1 { "s" } else { "" }
        );
        let line = out
            .lines()
            .find(|l| l.starts_with(&head) && l.contains("chosen among 2^64") == chosen)
            .expect("a row per pass count and column");
        let pair = |key: &str| -> (f64, f64) {
            let rest = &line[line.find(key).expect("both attacks") + key.len()..];
            let classical: f64 = rest.split_whitespace().next().unwrap().parse().unwrap();
            let qrest = &rest[rest.find("(quantum ").expect("quantum Core-SVP printed") + 9..];
            let quantum: f64 = qrest
                .split(')')
                .next()
                .unwrap()
                .trim()
                .parse()
                .unwrap();
            (classical, quantum)
        };
        let (uc, uq) = pair("usvp ");
        let (dc, dq) = pair("dual-hybrid ");
        ((uc.min(dc), uq.min(dq)), (uc, dc))
    };
    for passes in 1..=MAX_MASKS {
        let ((c0, q0), _) = parse_row("  ", passes, false);
        let ((c1, q1), _) = parse_row("  ", passes, true);
        assert_eq!(HINT_BITS[passes - 1], (c0, c1));
        assert_eq!(HINT_QUANTUM_BITS[passes - 1], (q0, q1));
        assert_eq!(hint_bits(passes), Some(c1));
        assert_eq!(hint_quantum_bits(passes), Some(q1));

        let ((k5_c0, k5_q0), _) = parse_row("  k=5, ", passes, false);
        let ((k5_c1, k5_q1), _) = parse_row("  k=5, ", passes, true);
        assert_eq!(K5_HINT_BITS[passes - 1], (k5_c0, k5_c1));
        assert_eq!(K5_HINT_QUANTUM_BITS[passes - 1], (k5_q0, k5_q1));
        assert!(
            k5_q1 >= QUANTUM_TARGET_BITS,
            "k=5 pass {passes}: {k5_q1} < {QUANTUM_TARGET_BITS}"
        );
    }
    assert_eq!((hint_bits(0), hint_bits(MAX_MASKS + 1)), (None, None));
    assert_eq!(TARGET_BITS, 128.0);
    assert_eq!(QUANTUM_TARGET_BITS, 150.0);
    let (vks, _) = roster(b"target", 7);
    let make = |masks: usize| {
        let all = (0..7).collect();
        Setup::with_masks(9, 1, 0, vks.clone(), all, slots(1..2, &[0]), 4, masks).map(|s| s.masks)
    };
    assert_eq!(make(1), Ok(1));
    assert_eq!(make(MASKS), Ok(2));
    assert_eq!(make(3), Err(SetupError::UnderTarget { masks: 3 }));
    // Rank::K5 meets the >= 150-bit quantum target across all 1..=3 passes.
    for masks in 1..=MAX_MASKS {
        let all = (0..7).collect();
        let s5 = Setup::with_rank(
            Rank::K5,
            9,
            1,
            0,
            vks.clone(),
            all,
            slots(1..2, &[0]),
            4,
            masks,
        )
        .unwrap();
        assert_eq!((s5.rank, s5.k(), s5.kn()), (Rank::K5, 5, 1280));
        assert!(s5.rank.hint_quantum_bits(masks).unwrap() >= QUANTUM_TARGET_BITS);
    }
    // Whatever the default constructors build is at the target.
    let all: Vec<Seat> = (0..7).collect();
    let default = Setup::new(9, 1, 0, vks.clone(), all, slots(1..2, &[0])).unwrap();
    assert!(hint_bits(default.masks).unwrap() >= TARGET_BITS);
}

#[test]
fn rank_k5_quantum_parity_profile_and_comparison() {
    use std::time::Instant;
    let n = 7usize;
    let (vks, keys) = roster(b"k4-vs-k5", n);
    let dealers: Vec<Seat> = (0..n as Seat).collect();
    let slot_list = slots(1..3, &[0]);

    let run_profile = |rank: Rank| {
        let t0 = Instant::now();
        let setup = Arc::new(
            Setup::with_rank(
                rank,
                9,
                1,
                0,
                vks.clone(),
                dealers.clone(),
                slot_list.clone(),
                2 * ((n - 1) / 3),
                MASKS,
            )
            .unwrap(),
        );
        let world = World {
            setup: setup.clone(),
            keys: keys.clone(),
        };
        let mut out = run_dkg(
            &setup,
            &keys,
            world.honest_except("k4-vs-k5", &[]),
            &mut Silent,
            beacons("k4-vs-k5"),
        )
        .unwrap();
        let dkg_ms = t0.elapsed().as_secs_f64() * 1e3;
        let pk = out.pool.public_key(0);
        assert_eq!(pk.t.len(), rank.k());
        let ct = encrypt_with(&pk, b"quantum parity payload", b"ad", &[7; 32]);
        let releases = release_all(&mut out, 0);
        for r in &releases {
            assert_eq!(verify(&out.pool, r), Ok(()));
        }
        let encoded = encode_vote_shares(&[releases[0].1.clone()]).unwrap();
        let decoded = decode_vote_shares(&encoded).unwrap();
        assert_eq!(decoded, vec![releases[0].1.clone()]);
        assert_eq!(encoded.len() - 1, releases[0].1.wire_len());
        let sk = combine(&out.pool, 0, &releases[..setup.d + 1]).unwrap();
        assert_eq!(sk.len(), rank.k());
        assert!(key_valid(&pk, &sk));
        assert_eq!(
            decrypt(&pk, &sk, &ct, b"ad").unwrap(),
            b"quantum parity payload"
        );
        (
            setup.slot_coords(),
            out.traffic.private,
            out.traffic.board.iter().sum::<u64>(),
            releases[0].1.wire_len(),
            ct.wire_len(),
            dkg_ms,
        )
    };

    let (coords4, priv4, board4, rel4, ct4, ms4) = run_profile(Rank::K4);
    let (coords5, priv5, board5, rel5, ct5, ms5) = run_profile(Rank::K5);
    // Exact byte comparison: k=5 adds 256 Z_q coordinates (+640 B at 20 bits)
    // to t, release share, and ciphertext u, and 512 coordinates (+1280 B/slot)
    // to each private deal opening.
    assert_eq!((coords4, coords5), (2576, 3088));
    assert_eq!(rel5 - rel4, 640);
    assert_eq!(ct5 - ct4, 640);
    assert!(priv5 > priv4 && board5 > board4);
    // Roster ceiling at q = 737281 for Rank::K5: n = 1868 all-dealing, 1869 refused.
    let carries_k5 = |n_roster: usize| {
        let f = (n_roster - 1) / 3;
        ACCEPT_MARGIN * Rank::K5.projection_budget(n_roster, f) <= AGG2 as f64
    };
    assert!((4..=1868).all(carries_k5));
    assert!(!carries_k5(1869));
    println!(
        "k=4 vs k=5 (n=7, 2 slots, 2 passes): coords/slot {coords4} vs {coords5}, private {priv4} vs {priv5} B, board {board4} vs {board5} B, release {rel4} vs {rel5} B, ct {ct4} vs {ct5} B, dkg {ms4:.1} vs {ms5:.1} ms"
    );
}

/// The three beacons of a generation taken from an earlier pool: each is
/// the released key of a slot set aside for its point, bound to the new
/// generation and to the point.
#[test]
fn beacons_come_from_released_keys_of_an_earlier_pool() {
    let world = World::new("beacon-source", 7, None, slots(1..4, &[OUTCOME_ANY, 0]));
    let mut first = run_dkg(
        &world.setup,
        &world.keys,
        world.honest_except("beacon-source", &[]),
        &mut Silent,
        beacons("genesis"),
    )
    .unwrap();
    let (vks, keys) = roster(b"beacon-source", 7);
    let next = Setup::new(9, 1, 1, vks, (0..7).collect(), slots(10..11, &[0])).unwrap();
    let next = World {
        setup: Arc::new(next),
        keys,
    };
    let mut key_of = |slot: usize| {
        let releases = release_all(&mut first, slot);
        combine(&first.pool, slot, &releases).unwrap()
    };
    // Slots 0, 2 and 4 are the rounds' any-outcome slots.
    let keys = [key_of(0), key_of(2), key_of(4)];
    let other = key_of(1);
    let from = |i: usize, setup: &Setup, point| {
        generation_beacon(&first.pool, 2 * i, &keys[i], setup, point)
    };
    let found = (
        from(0, &next.setup, BeaconPoint::AfterCommit).unwrap(),
        from(1, &next.setup, BeaconPoint::Closed).unwrap(),
        from(2, &next.setup, BeaconPoint::AfterShareCommit).unwrap(),
    );
    // One key gives another value for another point, and none for the
    // generation it came from, for a slot with an outcome, or when it is
    // not the slot's key.
    assert_ne!(
        from(1, &next.setup, BeaconPoint::AfterCommit),
        Some(found.1)
    );
    assert_eq!(from(1, &world.setup, BeaconPoint::Closed), None);
    let closed = BeaconPoint::Closed;
    assert_eq!(
        generation_beacon(&first.pool, 1, &other, &next.setup, closed),
        None
    );
    assert_eq!(
        generation_beacon(&first.pool, 2, &other, &next.setup, closed),
        None
    );
    let mut out = run_dkg(
        &next.setup,
        &next.keys,
        next.honest_except("beacon-next", &[]),
        &mut Silent,
        found,
    )
    .unwrap();
    assert_honest_outcome(&next, &mut out, &[]);
}

/// A contribution of twice the honest length is within what one dealer may
/// add: it stays in, nobody is blamed, and the key is within the capacity.
#[test]
fn a_contribution_of_twice_the_honest_length_stays_in() {
    let world = World::new("double", 7, None, slots(1..2, &[0, 1]));
    let corrupt = [5, 6];
    let mut adv = Puppets::new(&world, "double", &corrupt);
    adv.before = Box::new(|phase, view, vals| {
        if phase == Phase::Commit {
            for seat in [5, 6] {
                let d = Dealing::generate_with(
                    view.setup,
                    seat,
                    &mut rng("double"),
                    &aligned_secret(2),
                    &|_, _| None,
                    &|_, _| {},
                );
                puppet(vals, seat).dealing = Some(d);
            }
        }
    });
    let mut out = run_dkg(
        &world.setup,
        &world.keys,
        world.honest_except("double", &corrupt),
        &mut adv,
        beacons("double"),
    )
    .unwrap();
    assert!(out.faults.is_empty() && out.rebuilt.is_empty());
    assert_eq!(out.pool.qualified.len(), 7);
    assert_honest_outcome(&world, &mut out, &corrupt);
}

/// The t of a dealer, as its dealing has it, for a seat whose validator the
/// adversary drives from the usual seed.
fn true_t(world: &World, tag: &str, seat: Seat) -> Vec<PolyVec> {
    let mut v = world.validator(tag, seat);
    v.commit();
    v.dealing.as_ref().unwrap().public_t(&world.setup)
}

/// Every public key is the signed sum of the qualified dealers' t: the t on
/// the board in phase 6, or `known` for a dealer whose post there is not its
/// true t.
fn assert_keys_are_signed_sums(out: &Outcome, known: &[(Seat, Vec<PolyVec>)]) {
    for b in 0..out.pool.setup.slots.len() {
        let mut t = zero_vec(out.pool.setup.k());
        for &seat in &out.pool.qualified {
            let tj = match known.iter().find(|(s, _)| *s == seat) {
                Some((_, t)) => t[b].clone(),
                None => match out.board.get(Phase::Fingerprint, seat) {
                    Some(Body::Fingerprint { t, .. }) => t[b].clone(),
                    _ => panic!("dealer {seat} posted no t"),
                },
            };
            t = match out.pool.signs[b].negative(seat) {
                true => vec_sub(&t, &tj),
                false => vec_add(&t, &tj),
            };
        }
        assert_eq!(out.pool.t[b], t, "slot {b}: the key is not the signed sum");
    }
}

/// A dealer that moves last in phase 6 sees every honest t and posts the one
/// that would make the slot key a key it knows (variant 2). It committed to
/// its t in phase 5, when no honest t was visible, and the post does not
/// open that commitment. A dealer that commits in phase 5 to a t that is
/// not its own (variants 0 and 1) opens it, and fails on the tie: its t is
/// fixed by the shares it committed to in phase 1, and both ways of
/// dressing the false one are caught. In every case t is rebuilt from the
/// receivers' openings, and the dealer stays in the key with its true
/// contribution.
#[test]
fn rushing_dealer_cannot_plant_a_trapdoor() {
    for variant in 0..3 {
        let world = World::new("trapdoor", 7, None, slots(1..2, &[0, 1]));
        let corrupt = [5, 6];
        let truth = true_t(&world, "trapdoor", 6);
        let mut x = rng("trapdoor-target");
        let s_star = cbd_vec(&mut x, ETA);
        let e_star = cbd_vec(&mut x, ETA);
        let mut adv = Puppets::new(&world, "trapdoor", &corrupt);
        adv.after = Box::new(move |phase, view, vals, moves| {
            let shifted = |vals: &mut Vec<Validator>| {
                let d = puppet(vals, 6).dealing.as_ref().unwrap();
                let mut t = d.public_t(view.setup);
                t[0][0][0] = add(t[0][0][0], 1);
                (t, d.projection(view.setup, &view.public.projs, 0))
            };
            if phase == Phase::ShareCommit && variant < 2 {
                let (t, v) = shifted(vals);
                commit_claim(moves, vals, view, 6, 0, &t, &v);
            }
            if phase != Phase::Fingerprint {
                return;
            }
            let setup = view.setup;
            let target = vec_add(
                &mat_vec(&slot_matrix(&setup.slots[0]), &ntt_vec(&s_star)),
                &ntt_vec(&e_star),
            );
            // Everyone else's t of slot 0: the honest posts of the phase, as
            // sent, and the other puppet's. (The signs are not known yet; the
            // dealer aims at the plain sum.)
            let mut others = zero_vec(K);
            let honest = view.pending.iter().map(|p| p.body.clone());
            for body in honest.chain(body_of(moves, 5)) {
                if let Body::Fingerprint { t, .. } = body {
                    others = vec_add(&others, &t[0]);
                }
            }
            let Some(Body::Fingerprint {
                mut t,
                h,
                v,
                mut open,
                ..
            }) = body_of(moves, 6)
            else {
                unreachable!()
            };
            t[0] = (0..K).map(|k| poly_sub(&target[k], &others[k])).collect();
            if variant < 2 {
                t = shifted(vals).0;
                open = claim_opening(vals, view, 6, 0, &t, &v);
            }
            let d = puppet(vals, 6).dealing.as_ref().unwrap();
            let (mut wt, w) = d.ties(setup, view.public);
            if variant == 1 {
                // Make the public constant fit the claim; the receivers'
                // points then do not.
                wt[0] = t_functional(&view.public.ct, &t);
            }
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
        });
        let mut out = run_dkg(
            &world.setup,
            &world.keys,
            world.honest_except("trapdoor", &corrupt),
            &mut adv,
            beacons("trapdoor"),
        )
        .unwrap();
        match variant {
            0 => assert_eq!(out.faults[&6], vec![Fault::KeyConstant]),
            1 => assert!(matches!(out.faults[&6][0], Fault::BadFingerprint { .. })),
            _ => assert_eq!(out.faults[&6], vec![Fault::TieCommitment]),
        }
        assert_eq!(out.rebuilt, vec![6]);
        assert!(out.pool.qualified.contains(&6));
        assert_keys_are_signed_sums(&out, &[(6, truth)]);
        assert_honest_outcome(&world, &mut out, &corrupt);
    }
}

/// The functional of the tie of t is known once phase 5 has closed, before
/// any t is posted. A dealer that could still choose its t then would shift
/// it inside the functional's kernel and publish a key no share matches:
/// the tie polynomial and every receiver's check stay as they were. The
/// dealer below does exactly that, and is caught only because the shifted
/// t does not open its phase-5 commitment.
#[test]
fn shifting_t_in_the_kernel_of_a_stale_challenge_is_caught() {
    let world = World::new("kernel", 7, None, slots(1..2, &[0, 1]));
    let corrupt = [6];
    let truth = true_t(&world, "kernel", 6);
    let mut adv = Puppets::new(&world, "kernel", &corrupt);
    adv.after = Box::new(|phase, view, vals, moves| {
        if phase != Phase::Fingerprint {
            return;
        }
        let Some(Body::Fingerprint {
            t,
            wt,
            h,
            v,
            w,
            open,
        }) = body_of(moves, 6)
        else {
            unreachable!()
        };
        let k0 = |t: &[PolyVec]| t_functional(&view.public.ct, t);
        let base = k0(&t);
        assert_eq!(base, wt[0]);
        // The functional on nine coefficients of t, read off by linearity.
        let cols: Vec<Fp> = (0..FP + 1)
            .map(|i| {
                let mut t = t.clone();
                t[0][0][i] = add(t[0][0][i], 1);
                fp_sub(&k0(&t), &base)
            })
            .collect();
        let a: Vec<Vec<u32>> = (0..FP)
            .map(|r| (0..FP).map(|c| cols[c][r]).collect())
            .collect();
        let b: Vec<u32> = (0..FP).map(|r| neg(cols[FP][r])).collect();
        let mut shift = solve(a, b);
        shift.push(1);
        let mut forged = t.clone();
        for (i, s) in shift.iter().enumerate() {
            forged[0][0][i] = add(forged[0][0][i], *s);
        }
        assert_eq!(
            k0(&forged),
            base,
            "the shift is invisible to the functional"
        );
        let t = forged;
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
    });
    let mut out = run_dkg(
        &world.setup,
        &world.keys,
        world.honest_except("kernel", &corrupt),
        &mut adv,
        beacons("kernel"),
    )
    .unwrap();
    assert_eq!(out.faults[&6], vec![Fault::TieCommitment]);
    assert_eq!(out.rebuilt, vec![6]);
    assert_keys_are_signed_sums(&out, &[(6, truth)]);
    assert_honest_outcome(&world, &mut out, &corrupt);
}

/// What a seat holds, phase by phase. A dealer has destroyed its dealing
/// before its t is on the board, and cannot make its phase-6 post twice; a
/// receiver erases at the verdict on phase 8 and holds its key shares and
/// nothing else. The seat below runs the honest code under the adversary's
/// harness, which records its holdings after each phase.
#[test]
fn a_dealer_erases_before_its_t_is_posted_and_a_seat_at_the_verdict() {
    let world = World::new("erase", 7, None, slots(1..2, &[0, 1]));
    let corrupt = [6];
    let mut seen = vec![];
    let mut adv = Puppets::new(&world, "erase", &corrupt);
    adv.erasing = true;
    adv.after = Box::new(|phase, view, vals, moves| {
        let me = puppet(vals, 6);
        seen.push((phase, me.holdings()));
        if phase == Phase::Fingerprint {
            assert!(body_of(moves, 6).is_some(), "seat 6 posts its t");
            assert!(me.fingerprint(view.public).is_none(), "a second post");
        }
        // No t is on the board while the dealer set can change.
        if phase < Phase::Fingerprint {
            let shows_t = |p: &Post| matches!(p.body, Body::Fingerprint { .. });
            assert!(!moves.posts.iter().any(shows_t));
        }
    });
    let out = run_dkg(
        &world.setup,
        &world.keys,
        world.honest_except("erase", &corrupt),
        &mut adv,
        beacons("erase"),
    )
    .unwrap();
    let mut me = adv.vals.remove(0);
    drop(adv);
    let dealing = Holdings {
        dealing: true,
        salt_key: true,
        ..Holdings::default()
    };
    let receiving = Holdings {
        openings: 7,
        ..dealing
    };
    let summing = Holdings {
        rows: 2 * 7,
        tree: true,
        ..receiving
    };
    // The dealing is gone; the hint of the second pass, made from it, stays
    // until the verdict.
    let posted = Holdings {
        dealing: false,
        spare_hints: 1,
        ..summing
    };
    let want = [
        (Phase::Commit, dealing),
        (Phase::Deal, receiving),
        (Phase::Complain, receiving),
        (Phase::Answer, receiving),
        (Phase::ShareCommit, summing),
        (Phase::Fingerprint, posted),
        (Phase::FpComplain, posted),
        (Phase::Reveal, posted),
    ];
    assert_eq!(seen, want);
    let erased = Holdings {
        key_shares: 2,
        ..Holdings::default()
    };
    assert_eq!((me.stage(), me.holdings()), (Stage::Erased, erased));
    // An erased seat has no part left in the generation.
    assert!(me.commit().is_none() && me.opening_for(0).is_none());
    assert_eq!(me.holdings(), erased);
    let mut book = me.finish();
    let r = book.take(0).expect("a share of slot 0");
    assert_eq!(verify(&out.pool, &(6, r)), Ok(()));
    // A seat that never reached the verdict has no key share, and one whose
    // generation was abandoned holds nothing.
    let mut early = world.validator("erase", 6);
    early.commit();
    assert!(early.finish().shares.is_empty());
    let mut gone = world.validator("erase", 6);
    gone.commit();
    gone.abandon();
    assert_eq!(
        (gone.stage(), gone.holdings()),
        (Stage::Abandoned, Holdings::default())
    );
    assert!(gone.commit().is_none());
}

/// What is left of a dealing and of an opening once they are let go: the
/// buffers a corrupted seat would still hand over are overwritten, not only
/// released. `wipe` is what `drop` runs; the last block checks that it does.
#[test]
fn a_wiped_dealing_and_a_wiped_opening_hold_nothing() {
    let world = World::new("wipe", 7, None, slots(1..2, &[0, 1]));
    let setup = &world.setup;
    let mut d = Dealing::generate(setup, 3, &mut rng("wipe"));
    let mut o = d.opening(setup, 3, 5);
    assert!(!d.is_wiped() && o.shares.iter().any(|&x| x != 0));
    let (coef, shares) = (d.coef.len(), d.shares.len());
    d.wipe();
    // In place: the buffers are as long as they were and read zero.
    assert!(d.is_wiped());
    assert!(coef > 0 && (d.coef.len(), d.shares.len()) == (coef, shares));
    o.wipe();
    assert!(o.shares.is_empty() && o.salts.iter().all(|s| *s == [0; 32]));

    // Dropping is wiping, for a dealing, for an opening, and for the
    // dealing a validator lets go of.
    let wipes = || WIPES.with(|c| c.get());
    let d = Dealing::generate(setup, 3, &mut rng("wipe"));
    let o = d.opening(setup, 3, 5);
    let before = wipes();
    drop(o);
    assert_eq!(wipes(), before + 1);
    drop(d);
    assert_eq!(wipes(), before + 2);
    let mut v = world.validator("wipe", 3);
    v.commit();
    assert!(v.holdings().dealing && !v.holdings().seed);
    v.abandon();
    assert_eq!(wipes(), before + 3);
    assert_eq!(v.holdings(), Holdings::default());
}

/// If the projection matrix could be known before the shares are committed,
/// a dealer could commit a huge vector in its kernel under an honest mask,
/// and that vector would be in the key. The dealer below computes the matrix
/// it would get if the seed did not depend on the board.
#[test]
fn committing_a_kernel_vector_of_a_guessed_projection_is_caught() {
    let world = World::new("projection", 7, None, slots(1..2, &[0]));
    let corrupt = [6];
    let guess = keccak(&[b"pqtr/tske/v1/seed-signs", &world.setup.id]);
    let guessed = Projection::derive(&world.setup, &guess, 0, 0);
    let unit = |i: usize| {
        let mut e = vec![0u32; 2 * KN];
        e[i] = 1;
        guessed.apply(&e)
    };
    let cols: Vec<[u32; ROWS]> = (0..ROWS + 1).map(unit).collect();
    let a: Vec<Vec<u32>> = (0..ROWS)
        .map(|r| (0..ROWS).map(|c| cols[c][r]).collect())
        .collect();
    let b: Vec<u32> = (0..ROWS).map(|r| neg(cols[ROWS][r])).collect();
    let mut kernel = solve(a, b);
    kernel.push(1);
    kernel.resize(2 * KN, 0);
    assert_eq!(guessed.apply(&kernel), [0; ROWS]);
    let length = (norm2(kernel.iter().copied()) as f64).sqrt();
    assert!(length > 100.0 * NOISE_CAP);

    let mut adv = Puppets::new(&world, "projection", &corrupt);
    let secret = kernel.clone();
    adv.before = Box::new(move |phase, view, vals| {
        if phase == Phase::Commit {
            let d = Dealing::generate_with(
                view.setup,
                6,
                &mut rng("projection"),
                &|_| Some(secret.clone()),
                &|_, _| None,
                &|_, _| {},
            );
            puppet(vals, 6).dealing = Some(d);
        }
    });
    let mut out = run_dkg(
        &world.setup,
        &world.keys,
        world.honest_except("projection", &corrupt),
        &mut adv,
        beacons("projection"),
    )
    .unwrap();
    assert_eq!(
        out.pool.named,
        vec![6],
        "a contribution of norm {length:.0} is in a key"
    );
    assert_eq!(out.faults.keys().collect::<Vec<_>>(), [&6]);
    assert_eq!(out.faults[&6].last(), Some(&Fault::Oversized { slot: 0 }));
    assert_honest_outcome(&world, &mut out, &corrupt);
}

/// Vectors built to wrap around q under the projection do not come out short.
#[test]
fn wraparound_vectors_fail_the_projection() {
    let world = World::new("wrap", 4, None, slots(1..2, &[0]));
    let half = Q / 2;
    let mut x = rng("wrap");
    let shapes: Vec<Vec<u32>> = vec![
        (0..2 * KN).map(|i| if i < 2 { half } else { 0 }).collect(),
        (0..2 * KN)
            .map(|i| if i < 64 { half + (i as u32 % 3) } else { 0 })
            .collect(),
        (0..2 * KN)
            .map(|i| if i % 2 == 0 { Q / 3 } else { Q - Q / 3 })
            .collect(),
        // Twice the per-dealer bound in every coordinate.
        (0..2 * KN)
            .map(|_| 2 * (BV2 as f64).sqrt() as u32)
            .collect(),
        (0..2 * KN)
            .map(|_| from_i64(x.cbd(ETA_Y) as i64 * 40))
            .collect(),
    ];
    for (k, shape) in shapes.iter().enumerate() {
        let mut smallest = u64::MAX;
        for trial in 0..200u32 {
            let proj = Projection::derive(&world.setup, &keccak(&[&trial.to_le_bytes()]), k, 0);
            smallest = smallest.min(norm2(proj.apply(shape)));
        }
        assert!(
            smallest > 10 * AGG2,
            "shape {k}: projection norm^2 {smallest}"
        );
    }
}

/// The claim that the key norm does not grow with the number of corrupt
/// dealers, at the size where it matters: 2000 dealers, 666 of them with
/// the same contribution of twice the honest length. Added up they are five
/// times the noise capacity. No key is generated here: the test builds the
/// contributions and their projections as the board would hold them and
/// runs the choice of signs.
#[test]
fn aligned_contributions_do_not_add_up_in_the_key() {
    let n = 2000;
    let (vks, _) = roster(b"aligned", n);
    let all: Vec<Seat> = (0..n as Seat).collect();
    let setup = Setup::new(9, 1, 0, vks, all.clone(), slots(1..2, &[0])).unwrap();
    let seed = keccak(&[b"aligned seed"]);
    let proj = Projection::derive(&setup, &seed, 0, 0);
    let mut x = rng("aligned");
    let common = vec![2u32; 2 * KN];
    let alone = (norm2(common.iter().copied()) as f64).sqrt();
    assert!(setup.f as f64 * alone > 4.5 * NOISE_CAP);
    let first = Signs::derive(&setup, &seed, 0, 0);
    let key_norm = |xs: &[Vec<u32>], signs: &Signs| {
        let mut sum = vec![0u32; 2 * KN];
        for (seat, xj) in xs.iter().enumerate() {
            for (acc, c) in sum.iter_mut().zip(xj) {
                *acc = if signs.negative(seat as Seat) {
                    sub(*acc, *c)
                } else {
                    add(*acc, *c)
                };
            }
        }
        (norm2(sum) as f64).sqrt()
    };
    for scenario in 0..2 {
        // Scenario 0: the corrupt dealers commit the same vector. Scenario 1:
        // each commits it with the sign that candidate 0 will undo. No dealer
        // can do that, because the signs do not exist when it commits; it
        // stands for the candidates, one in thousands, whose signs happen to
        // line the corrupt contributions up.
        let xs: Vec<Vec<u32>> = (0..n)
            .map(|seat| match seat < setup.f {
                true if scenario == 1 && first.negative(seat as Seat) => {
                    common.iter().map(|&c| neg(c)).collect()
                }
                true => common.clone(),
                false => (0..2 * KN).map(|_| from_i64(x.cbd(ETA) as i64)).collect(),
            })
            .collect();
        let vs: Vec<Vec<i32>> = xs
            .iter()
            .map(|xj| {
                let rx = proj.apply(xj);
                let v: Vec<u32> = (0..ROWS)
                    .map(|r| add(rx[r], from_i64(x.cbd(ETA_Y) as i64)))
                    .collect();
                centered(&v)
            })
            .collect();
        for v in &vs {
            let own: u64 = v.iter().map(|&a| (a as i64 * a as i64) as u64).sum();
            assert!(own <= BV2, "a projection of {own} would be named");
        }
        let projections: Vec<(Seat, &[i32])> = all
            .iter()
            .map(|&j| (j, vs[j as usize].as_slice()))
            .collect();
        let (cand, signs) = choose_signs(&setup, &seed, 0, &projections).unwrap();
        assert!(signed_norm2(&signs, &projections) <= AGG2);
        let norm = key_norm(&xs, &signs);
        assert!(norm <= NOISE_CAP, "key norm {norm}");
        if scenario == 1 {
            // Candidate 0 would have given a key five times the capacity,
            // and its projection shows it.
            assert!(cand > 0);
            assert!(signed_norm2(&first, &projections) > 100 * AGG2);
            assert!(key_norm(&xs, &first) > 4.5 * NOISE_CAP);
        }
        println!("scenario {scenario}: candidate {cand}, key norm {norm:.0} of {NOISE_CAP}");
    }
    // A sum that no signs make short has no candidate.
    let long = vec![1 << 16; ROWS];
    assert!(choose_signs(&setup, &seed, 0, &[(0, long.as_slice())]).is_none());
}

/// A validator commits to its share under every sign candidate, and only
/// the leaf of the candidate in force opens at release: its share under
/// another candidate, with that candidate's own path, is refused.
#[test]
fn a_release_under_another_sign_candidate_is_rejected() {
    let world = World::new("other-candidate", 7, None, slots(1..2, &[0]));
    let corrupt = [0];
    let mut seed = None;
    // What the seat holds before it erases: its shares from each dealer and
    // the path and salt of every candidate's leaf.
    let mut held = None;
    let mut adv = Puppets::new(&world, "other-candidate", &corrupt);
    adv.after = Box::new(|phase, view, vals, _| {
        if phase == Phase::ShareCommit {
            seed = Some(view.public.seed_signs);
        }
        if phase == Phase::Reveal {
            let me = puppet(vals, 0);
            let tree = me.tree.as_ref().unwrap();
            let opens: Vec<_> = (0..CANDIDATES)
                .map(|cand| {
                    let path = tree.path(share_leaf_index(0, cand)).unwrap();
                    (path, share_salt(&me.salt_key, 0, cand))
                })
                .collect();
            held = Some((me.rows[0].clone(), opens));
        }
    });
    let out = run_dkg(
        &world.setup,
        &world.keys,
        world.honest_except("other-candidate", &corrupt),
        &mut adv,
        beacons("other-candidate"),
    )
    .unwrap();
    drop(adv);
    let (rows, opens) = held.unwrap();
    let release = |cand: usize| {
        let signs = Signs::derive(&world.setup, &seed.unwrap(), 0, cand);
        let mut share = vec![0u32; KN];
        for (i, row) in &rows {
            for (acc, x) in share.iter_mut().zip(&row[..KN]) {
                *acc = if signs.negative(*i) {
                    sub(*acc, *x)
                } else {
                    add(*acc, *x)
                };
            }
        }
        let s = VoteShare {
            pool: world.setup.id,
            slot: 0,
            share,
            path: opens[cand].0.clone(),
            salt: opens[cand].1,
        };
        (0, s)
    };
    let chosen = out.pool.cand[0] as usize;
    assert_eq!(verify(&out.pool, &release(chosen)), Ok(()));
    // The leaf is salted: the right share under another salt does not open it.
    let mut unsalted = release(chosen);
    unsalted.1.salt = [0; 32];
    assert_eq!(verify(&out.pool, &unsalted), Err(ReleaseError::Share));
    for other in [(chosen + 1) % CANDIDATES, (chosen + 77) % CANDIDATES] {
        assert_eq!(verify(&out.pool, &release(other)), Err(ReleaseError::Share));
    }
}

/// A corrupt dealer that goes silent once the signs are known does not take
/// its contribution out of the key: its projection and fingerprint are
/// rebuilt from the receivers' openings and the key is the signed sum of
/// all seven.
#[test]
fn a_dealer_silent_after_the_signs_stays_in_the_key() {
    let world = World::new("withdraw", 7, None, slots(1..3, &[0]));
    let corrupt = [5, 6];
    let truth = true_t(&world, "withdraw", 6);
    let mut adv = Puppets::new(&world, "withdraw", &corrupt);
    adv.after = Box::new(|phase, _, _, moves| {
        // Seat 6 has seen the seed of the signs (it is public when phase 4
        // closes) and posts nothing from phase 6 on.
        if phase >= Phase::Fingerprint {
            moves.posts.retain(|p| p.from != 6);
        }
    });
    let mut out = run_dkg(
        &world.setup,
        &world.keys,
        world.honest_except("withdraw", &corrupt),
        &mut adv,
        beacons("withdraw"),
    )
    .unwrap();
    assert_eq!(out.rebuilt, vec![6]);
    assert!(out.faults.is_empty());
    assert_eq!(out.pool.qualified, (0..7).collect::<Vec<Seat>>());
    assert_keys_are_signed_sums(&out, &[(6, truth)]);
    assert_honest_outcome(&world, &mut out, &corrupt);
}

/// The projection matrices and the signs come from a seed that takes in
/// every post of phases 1 to 4 and the beacon published after them: change
/// either and the signs change.
#[test]
fn the_signs_depend_on_the_board_and_the_beacon() {
    let run = |beacon: &str, complain: bool| {
        let world = World::new("sign-seed", 7, None, slots(1..5, &[0]));
        let corrupt = [6];
        let mut adv = Puppets::new(&world, "sign-seed", &corrupt);
        adv.after = Box::new(move |phase, _, vals, moves| {
            if phase == Phase::Complain && complain {
                // A complaint that changes nothing but the board: seat 6
                // reports dealer 0 missing, and dealer 0 answers.
                let body = Body::Complain {
                    missing: vec![0],
                    bad: vec![],
                };
                repost(moves, vals, 6, body);
            }
        });
        let mut known = beacons("sign-seed");
        known.1 = keccak(&[beacon.as_bytes()]);
        let out = run_dkg(
            &world.setup,
            &world.keys,
            world.honest_except("sign-seed", &corrupt),
            &mut adv,
            known,
        )
        .unwrap();
        assert_eq!(out.pool.qualified.len(), 7);
        (out.pool.signs.clone(), out.pool.t.clone())
    };
    let base = run("a", false);
    assert_eq!(base, run("a", false));
    assert_ne!(base.0, run("b", false).0, "the signs ignore the beacon");
    assert_ne!(base.0, run("a", true).0, "the signs ignore the board");
    // Different seeds give different sign vectors and matrices.
    let world = World::new("sign-seed", 7, None, slots(1..2, &[0]));
    let (one, two) = (keccak(&[b"one"]), keccak(&[b"two"]));
    let signs = |seed, slot, cand| -> Vec<bool> {
        let s = Signs::derive(&world.setup, seed, slot, cand);
        (0..7).map(|j| s.negative(j)).collect()
    };
    let distinct: std::collections::BTreeSet<Vec<bool>> = (0..CANDIDATES)
        .flat_map(|c| [signs(&one, 0, c), signs(&two, 0, c), signs(&one, 1, c)])
        .collect();
    assert!(
        distinct.len() > 100,
        "{} sign vectors of 128",
        distinct.len()
    );
    let unit: Vec<u32> = (0..2 * KN as u32).map(|i| (i == 0) as u32).collect();
    assert_ne!(
        Projection::derive(&world.setup, &one, 0, 0).apply(&unit),
        Projection::derive(&world.setup, &two, 0, 0).apply(&unit)
    );
}

/// The functionals of the two ties are the same for every dealer and are
/// drawn after phase 5. What fixes a dealer's t and projections before
/// them is its phase-5 commitment: it changes with any entry of either,
/// with the dealer, the pass and the salt, and only the post that was
/// committed to opens it. The functionals see every entry.
#[test]
fn the_tie_commitment_binds_t_and_the_projections() {
    let world = World::new("tie-commitment", 7, None, slots(1..2, &[0, 1]));
    let setup = &world.setup;
    let seed = keccak(&[b"seed"]);
    let v = vec![vec![0i32; ROWS]; 2];
    let t = vec![zero_vec(K); 2];
    let salt = [5u8; 32];
    let base = tie_leaf(setup, 3, 0, &salt, &t, &v);
    let cv = proj_coeffs(setup, &seed, 0);
    let ct = t_coeffs(setup, &seed);
    for (b, r) in [(0, 0), (0, ROWS - 1), (1, 17)] {
        let mut other = v.clone();
        other[b][r] = 1;
        assert_ne!(tie_leaf(setup, 3, 0, &salt, &t, &other), base);
        assert_ne!(
            proj_value(&cv, &other),
            proj_value(&cv, &v),
            "entry {r} of slot {b}"
        );
    }
    let mut other = t.clone();
    other[1][3][200] = 1;
    assert_ne!(tie_leaf(setup, 3, 0, &salt, &other, &v), base);
    assert_ne!(t_functional(&ct, &other), t_functional(&ct, &t));
    assert_ne!(tie_leaf(setup, 4, 0, &salt, &t, &v), base);
    assert_ne!(tie_leaf(setup, 3, 1, &salt, &t, &v), base);
    assert_ne!(tie_leaf(setup, 3, 0, &[6; 32], &t, &v), base);
    // A pass has its own functional, and another seed another.
    assert_ne!(proj_coeffs(setup, &seed, 1), cv);
    assert_ne!(t_coeffs(setup, &keccak(&[b"other"])), ct);
    // An opening: the right number of leaves, the committed root, the leaf
    // of the pass.
    let leaves = vec![base, tie_leaf(setup, 3, 1, &salt, &[], &v)];
    let root = tie_commitment(setup, 3, &leaves);
    let open = TieOpening {
        salt,
        leaves: leaves.clone(),
    };
    assert!(open.opens(setup, 3, 0, Some(&root), &t, &v));
    assert!(open.opens(setup, 3, 1, Some(&root), &[], &v));
    assert!(!open.opens(setup, 3, 0, None, &t, &v));
    assert!(!open.opens(setup, 3, 0, Some(&root), &other, &v));
    assert!(!open.opens(setup, 3, 1, Some(&root), &t, &v));
    assert!(!open.opens(setup, 4, 0, Some(&root), &t, &v));
    let short = TieOpening {
        salt,
        leaves: leaves[..1].to_vec(),
    };
    assert!(!short.opens(
        setup,
        3,
        0,
        Some(&tie_commitment(setup, 3, &leaves[..1])),
        &t,
        &v
    ));
}

/// A dealer commits to one dealing and, after seeing the others' phase-2
/// posts, deals a different one. The phase-1 commitment rules it out.
#[test]
fn dealing_changed_after_commitment_is_rejected() {
    let world = World::new("swap", 7, None, slots(1..2, &[0]));
    let corrupt = [6];
    let mut adv = Puppets::new(&world, "swap", &corrupt);
    adv.after = Box::new(|phase, view, vals, moves| {
        if phase == Phase::Deal {
            let fresh = Dealing::generate(view.setup, 6, &mut rng("swap-second"));
            let deal = fresh.deal(view.setup, 6, &view.public.seed1);
            moves.private = (0..6).map(|to| fresh.opening(view.setup, 6, to)).collect();
            puppet(vals, 6).dealing = Some(fresh);
            repost(moves, vals, 6, Body::Deal(deal));
        }
    });
    let mut out = run_dkg(
        &world.setup,
        &world.keys,
        world.honest_except("swap", &corrupt),
        &mut adv,
        beacons("swap"),
    )
    .unwrap();
    assert_eq!(
        out.faults[&6],
        vec![Fault::BadDeal("slot roots differ from the commitment")]
    );
    assert!(!out.pool.qualified.contains(&6));
    assert_honest_outcome(&world, &mut out, &corrupt);
}

/// A dealer withholds an honest receiver's shares. The receiver can prove
/// nothing, so it asks on the board; the dealer stays in only by opening the
/// committed shares there.
#[test]
fn withheld_shares_must_be_opened_correctly_on_the_board() {
    for variant in 0..3 {
        let world = World::new("withheld", 7, None, slots(1..2, &[0]));
        let corrupt = [6];
        let mut adv = Puppets::new(&world, "withheld", &corrupt);
        adv.after = Box::new(move |phase, _, vals, moves| match phase {
            Phase::Deal => moves.private.retain(|o| o.to != 2),
            Phase::Answer => match variant {
                0 => {}
                1 => {
                    let Some(Body::Answer { mut openings }) = body_of(moves, 6) else {
                        unreachable!()
                    };
                    openings[0].shares[OFF_MU] = add(openings[0].shares[OFF_MU], 1);
                    repost(moves, vals, 6, Body::Answer { openings });
                }
                _ => moves.posts.clear(),
            },
            _ => {}
        });
        let mut out = run_dkg(
            &world.setup,
            &world.keys,
            world.honest_except("withheld", &corrupt),
            &mut adv,
            beacons("withheld"),
        )
        .unwrap();
        match variant {
            0 => assert!(out.pool.qualified.contains(&6) && out.faults.is_empty()),
            1 => assert!(
                !out.pool.qualified.contains(&6)
                    && out.faults[&6] == vec![Fault::BadAnswer { to: 2 }]
            ),
            _ => assert!(
                !out.pool.qualified.contains(&6) && out.absent == vec![6] && out.faults.is_empty()
            ),
        }
        assert_honest_outcome(&world, &mut out, &corrupt);
    }
}

/// A validator that could know the release challenge before committing to
/// its share could commit to a wrong share that still fits its fingerprint.
/// The validator below knows both beacons and computes the challenge from
/// the board as it stands when it moves, last, in phase 5.
#[test]
fn a_share_committed_against_a_guessed_release_challenge_is_rejected() {
    let world = World::new("guess", 7, None, slots(1..2, &[0]));
    let corrupt = [0];
    let known = beacons("guess");
    let mut forged_shares = None;
    let mut adv = Puppets::new(&world, "guess", &corrupt);
    adv.after = Box::new(|phase, view, vals, moves| {
        if phase != Phase::ShareCommit {
            return;
        }
        let setup = view.setup;
        let mut board = view.board.preview(setup, view.pending);
        board.beacon2 = known.2;
        let mut guess = Public {
            seed_signs: view.public.seed_signs,
            ..Public::default()
        };
        guess.after_share_commit(setup, &board);
        // Under every sign candidate: its true signed sum of shares of slot
        // 0, and a wrong one with the mask adjusted so the guessed
        // fingerprint is unchanged.
        let me = puppet(vals, 0);
        let mut wrongs = vec![];
        let mut leaves = vec![];
        for cand in 0..CANDIDATES {
            let signs = Signs::derive(setup, &view.public.seed_signs, 0, cand);
            let mut s = vec![0u32; KN];
            let mut mu = [0u32; FP];
            for &i in &view.public.qualified {
                let o = me.opening_from(view.public, i).unwrap();
                let signed = |x: u32| if signs.negative(i) { neg(x) } else { x };
                for c in 0..KN {
                    s[c] = add(s[c], signed(o.shares[OFF_S + c]));
                }
                for a in 0..FP {
                    mu[a] = add(mu[a], signed(o.shares[OFF_MU + a]));
                }
            }
            let mut wrong = s.clone();
            wrong[0] = add(wrong[0], 1);
            let shift = fp_sub(&fp_dot(&guess.rho2[0], &wrong), &fp_dot(&guess.rho2[0], &s));
            let mu = fp_sub(&mu, &shift);
            leaves.push(share_leaf(setup, 0, cand, 0, &wrong, &mu, &[7; 32]));
            wrongs.push(wrong);
        }
        let tree = share_tree(leaves);
        let Some(Body::ShareCommit { tie, .. }) = body_of(moves, 0) else {
            unreachable!()
        };
        repost(
            moves,
            vals,
            0,
            Body::ShareCommit {
                root: tree.root(),
                tie,
            },
        );
        forged_shares = Some((wrongs, tree));
    });
    let mut out = run_dkg(
        &world.setup,
        &world.keys,
        world.honest_except("guess", &corrupt),
        &mut adv,
        known,
    )
    .unwrap();
    drop(adv);
    let (mut wrongs, tree) = forged_shares.unwrap();
    let cand = out.pool.cand[0] as usize;
    let forged = (
        0,
        VoteShare {
            pool: world.setup.id,
            slot: 0,
            share: wrongs.swap_remove(cand),
            path: tree.path(share_leaf_index(0, cand)).unwrap(),
            salt: [7; 32],
        },
    );
    let honest = release_all(&mut out, 0);
    let truth = combine(&out.pool, 0, &honest).unwrap();
    assert_eq!(
        verify(&out.pool, &forged),
        Err(ReleaseError::Share),
        "a wrong share passed release verification"
    );
    let mut all = vec![forged];
    all.extend(honest);
    assert_eq!(combine(&out.pool, 0, &all), Ok(truth));
}

/// The board admits a post only when it opens under the statement its
/// sender signed for the phase's round, and one per seat and phase.
#[test]
fn board_admits_one_post_per_seat_and_phase_under_its_statement() {
    let world = World::new("board", 4, None, slots(1..2, &[0]));
    let setup = &world.setup;
    let mut board = Board::new(setup);
    let round = board.round(Phase::Commit);
    // Seat 0 registers a post and signs its round. Seat 1 signs a round
    // with another post. Seat 0's post, claimed for seat 1, opens under
    // nothing seat 1 signed.
    let mine = Post {
        from: 0,
        body: Body::Commit { root: [7; 32] },
    };
    let theirs = Post {
        from: 1,
        body: Body::Commit { root: [9; 32] },
    };
    let (closed, openings) = seal(0, round, [1; 32], &[(setup, &mine)]).unwrap();
    let (closed1, openings1) = seal(1, round, [2; 32], &[(setup, &theirs)]).unwrap();
    board.admit(closed.sign(&world.keys[0]));
    let moved = Post {
        from: 1,
        body: mine.body.clone(),
    };
    // Seat 1 has not signed its round yet: its own post is not read.
    assert!(!board.post(setup, theirs.clone(), &openings1[0]));
    board.admit(closed1.sign(&world.keys[1]));
    assert!(!board.post(setup, moved.clone(), &openings[0]));
    assert!(!board.post(setup, moved, &openings1[0]));
    assert!(board.post(setup, theirs, &openings1[0]));
    // A second post of seat 1 in the phase, under a statement it signs for
    // it, is refused: the first statement on record stands, and one post
    // per seat and phase.
    assert!(!post(
        &mut board,
        &world,
        Post {
            from: 1,
            body: Body::Commit { root: [8; 32] }
        }
    ));
    assert!(!board.post(
        setup,
        Post {
            from: 9,
            body: mine.body.clone()
        },
        &openings[0]
    ));
    // Seat 0's own post, under its own statement.
    assert!(board.post(setup, mine, &openings[0]));
    assert_eq!(board.phase(Phase::Commit).count(), 2);
    assert!(board.statement(Phase::Commit, 2).is_none());
}
