//! pqtr-tske: Z_q (q = 737281) arithmetic, the 256-point NTT, Shamir on the
//! multiplicative domain, the slot KEM, dealing, board checks and release.
use criterion::{BatchSize, criterion_group, criterion_main};
use pqtr_bench::{CpuTime, Rng};
use pqtr_core::{Slot, keccak};
use pqtr_tske::dkg::{Phase, Projection, Public, opening_committed};
use pqtr_tske::field::{self, Fp, Xof};
use pqtr_tske::kem;
use pqtr_tske::params::{FP, K, KN, N, Q, Setup};
use pqtr_tske::release::{VoteShare, combine, verify_share};
use pqtr_tske::ring::{self, Poly, PolyVec};
use pqtr_tske::shamir::{Domain, fp_interpolate, fp_poly_eval, poly_eval};
use pqtr_tske::sim::{Outcome, Silent, roster, run_dkg};
use pqtr_tske::validator::{Dealing, Validator};
use std::hint::black_box;
use std::sync::Arc;

type C = criterion::Criterion<CpuTime>;

fn fq(rng: &mut Rng, len: usize) -> Vec<u32> {
    (0..len).map(|_| rng.below(Q as u64) as u32).collect()
}

fn poly(rng: &mut Rng) -> Poly {
    std::array::from_fn(|_| rng.below(Q as u64) as u32)
}

fn field_and_ring(c: &mut C) {
    let mut rng = Rng(21);
    let mut g = c.benchmark_group("tske/field");
    let a = fq(&mut rng, 4096);
    let b2 = fq(&mut rng, 4096);
    g.bench_function("mul-4096", |b| {
        b.iter(|| {
            a.iter()
                .zip(&b2)
                .fold(0u32, |acc, (&x, &y)| field::add(acc, field::mul(x, y)))
        })
    });
    g.bench_function("inv", |b| b.iter(|| field::inv(black_box(a[1]))));
    let weights = fq(&mut rng, FP * KN);
    let values = fq(&mut rng, KN);
    g.bench_function("fp-dot-1024", |b| {
        b.iter(|| field::fp_dot(black_box(&weights), black_box(&values)))
    });
    g.bench_function("xof-fq-vec-256", |b| {
        b.iter(|| Xof::new(&[b"bench", black_box(&[1u8; 32])]).fq_vec(N))
    });
    g.bench_function("xof-cbd-eta2-1024", |b| {
        b.iter(|| {
            let mut x = Xof::new(&[b"bench", black_box(&[1u8; 32])]);
            (0..KN).map(|_| x.cbd(field::Cbd::fixed(2))).sum::<i32>()
        })
    });
    g.bench_function("xof-cbd-eta3200-256", |b| {
        b.iter(|| {
            let mut x = Xof::new(&[b"bench", black_box(&[1u8; 32])]);
            (0..256)
                .map(|_| x.cbd(field::Cbd::fixed(3200)))
                .sum::<i32>()
        })
    });
    g.finish();

    let mut g = c.benchmark_group("tske/ring");
    let p = poly(&mut rng);
    g.bench_function("ntt-256", |b| {
        b.iter_batched_ref(|| p, ring::ntt, BatchSize::SmallInput)
    });
    g.bench_function("intt-256", |b| {
        b.iter_batched_ref(|| p, ring::intt, BatchSize::SmallInput)
    });
    g.bench_function("ntt-transpose-256", |b| {
        b.iter_batched_ref(|| p, ring::ntt_transpose, BatchSize::SmallInput)
    });
    g.bench_function("expand-a", |b| {
        b.iter(|| ring::expand_a(black_box(&[4; 32])))
    });
    let m = ring::expand_a(&[4; 32]);
    let s: PolyVec = (0..K).map(|_| poly(&mut rng)).collect();
    g.bench_function("mat-vec", |b| {
        b.iter(|| ring::mat_vec(black_box(&m), black_box(&s)))
    });
    let flat: Vec<u32> = ring::flat(&s).collect();
    let mut packed = vec![];
    ring::pack_fq(&flat, &mut packed);
    g.bench_function("pack-fq-1024", |b| {
        b.iter(|| {
            let mut out = Vec::with_capacity(packed.len());
            ring::pack_fq(black_box(&flat), &mut out);
            out
        })
    });
    g.bench_function("unpack-fq-1024", |b| {
        b.iter(|| ring::unpack_bits(&mut black_box(&packed[..]), 20, K * N).unwrap())
    });
    g.finish();
}

fn shamir(c: &mut C) {
    let mut rng = Rng(22);
    let mut g = c.benchmark_group("tske/shamir");
    for n in [16usize, 100, 2000] {
        let d = 2 * ((n - 1) / 3);
        let dom = Domain::new(n);
        let coeffs = fq(&mut rng, d + 1);
        let mut buf = vec![0u32; dom.size];
        // One coordinate dealt to every seat.
        g.bench_function(format!("eval-all/n{n}"), |b| {
            b.iter(|| dom.eval_all(black_box(&coeffs), &mut buf))
        });
        g.bench_function(format!("poly-eval/deg{d}"), |b| {
            b.iter(|| poly_eval(black_box(&coeffs), 12345))
        });
        let seats: Vec<u16> = (0..=d as u16).collect();
        g.bench_function(format!("lagrange-at-zero/{}", d + 1), |b| {
            b.iter(|| dom.lagrange_at_zero(black_box(&seats)))
        });
        let fp_coeffs: Vec<Fp> = (0..=d)
            .map(|_| std::array::from_fn(|_| rng.below(Q as u64) as u32))
            .collect();
        g.bench_function(format!("fp-poly-eval/deg{d}"), |b| {
            b.iter(|| fp_poly_eval(black_box(&fp_coeffs), 12345))
        });
        if n <= 100 {
            let xs = &dom.points[..d + 1];
            let ys: Vec<Fp> = xs.iter().map(|&x| fp_poly_eval(&fp_coeffs, x)).collect();
            g.bench_function(format!("fp-interpolate/{}", d + 1), |b| {
                b.iter(|| fp_interpolate(black_box(xs), black_box(&ys)))
            });
        }
    }
    g.finish();
}

struct World {
    setup: Arc<Setup>,
    out: Outcome,
}

fn world(n: usize, slots: usize) -> World {
    let tag = format!("bench-{n}");
    let (vks, keys) = roster(tag.as_bytes(), n);
    let slot_list: Vec<Slot> = (0..slots as u64)
        .map(|r| Slot {
            chain_id: 1,
            epoch: 1,
            round: 1 + r,
            outcome: 0,
        })
        .collect();
    let dealers: Vec<u16> = (0..n as u16).collect();
    let setup = Arc::new(Setup::new(1, 1, 0, vks, dealers, slot_list).expect("setup"));
    let honest: Vec<Validator> = (0..n)
        .map(|i| {
            let seed = keccak(&[b"bench-seed", tag.as_bytes(), &(i as u32).to_le_bytes()]);
            Validator::new(setup.clone(), i as u16, seed)
        })
        .collect();
    let beacons = (
        keccak(&[b"beacon1"]),
        keccak(&[b"beacon-signs"]),
        keccak(&[b"beacon2"]),
    );
    let out = run_dkg(&setup, &keys, honest, &mut Silent, beacons).expect("honest run");
    World { setup, out }
}

fn dealing(c: &mut C) {
    let mut g = c.benchmark_group("tske/dkg");
    g.sample_size(10);
    for n in [16usize, 100] {
        let w = world(n, 2);
        let setup = &w.setup;
        // Dealer: sample, share every coordinate, commit; then the public post.
        g.bench_function(format!("dealing-generate/n{n}/slots2"), |b| {
            b.iter(|| Dealing::generate(setup, 0, &mut Xof::new(&[b"bench-dealer"])))
        });
        let d = Dealing::generate(setup, 0, &mut Xof::new(&[b"bench-dealer"]));
        let seed1 = keccak(&[b"seed1"]);
        g.bench_function(format!("dealing-deal/n{n}/slots2"), |b| {
            b.iter(|| d.deal(setup, 0, black_box(&seed1)))
        });
        g.bench_function(format!("dealing-opening/n{n}"), |b| {
            b.iter(|| d.opening(setup, 0, black_box(1)))
        });
        // Receiver: one dealer's opening against that dealer's public post.
        let mut public = Public::after_commit(setup, &w.out.board);
        public.after_deal(setup, &w.out.board);
        let dealer = *public.dealers.keys().next().expect("a qualified dealer");
        let dp = &public.dealers[&dealer];
        let rng = &mut Xof::new(&[
            b"pqtr/tske/v1/dealer-rng",
            &keccak(&[
                b"bench-seed",
                format!("bench-{n}").as_bytes(),
                &(dealer as u32).to_le_bytes(),
            ]),
            &setup.id,
        ]);
        let theirs = Dealing::generate(setup, dealer, rng);
        let o = theirs.opening(setup, dealer, 1);
        assert!(opening_committed(setup, &dp.deal, &o) && dp.degree_ok(setup, &o));
        g.bench_function(format!("check-opening/n{n}/slots2"), |b| {
            b.iter(|| opening_committed(setup, &dp.deal, black_box(&o)) && dp.degree_ok(setup, &o))
        });
        // Everyone: the public checks of all n deal posts on the board.
        g.bench_function(format!("board-after-deal/n{n}/slots2"), |b| {
            b.iter(|| {
                let mut p = Public::after_commit(setup, &w.out.board);
                p.after_deal(setup, &w.out.board);
                p.dealers.len()
            })
        });
        let root = keccak(&[b"root"]);
        g.bench_function(format!("projection-derive/n{n}"), |b| {
            b.iter(|| Projection::derive(setup, black_box(&root), 0, 0))
        });
        let proj = Projection::derive(setup, &root, 0, 0);
        let x: Vec<u32> = (0..2 * KN as u32).map(|i| i * 7919 % Q).collect();
        g.bench_function(format!("projection-apply/n{n}"), |b| {
            b.iter(|| proj.apply(black_box(&x)))
        });
        let _ = Phase::Commit;
    }
    // Whole network in one process, all phases, all validators (uses every
    // core), each phase one height of a consensus chain among them.
    let n = 16;
    let tag = format!("bench-{n}");
    let (vks, keys) = roster(tag.as_bytes(), n);
    let slots = vec![
        Slot {
            chain_id: 1,
            epoch: 1,
            round: 1,
            outcome: 0,
        },
        Slot {
            chain_id: 1,
            epoch: 1,
            round: 2,
            outcome: 0,
        },
    ];
    let setup = Arc::new(Setup::new(1, 1, 0, vks, (0..n as u16).collect(), slots).unwrap());
    g.bench_function("run-dkg/n16/slots2", |b| {
        b.iter(|| {
            let honest: Vec<Validator> = (0..n)
                .map(|i| Validator::new(setup.clone(), i as u16, [i as u8; 32]))
                .collect();
            run_dkg(
                &setup,
                &keys,
                honest,
                &mut Silent,
                ([1; 32], [2; 32], [3; 32]),
            )
            .unwrap()
            .pool
            .qualified
            .len()
        })
    });
    g.finish();
}

fn release(c: &mut C) {
    let mut g = c.benchmark_group("tske/release");
    for n in [16usize, 100] {
        let mut w = world(n, 2);
        let pp = w.out.pool.clone();
        let pk = pp.public_key(0);
        let releases: Vec<(u16, VoteShare)> = w
            .out
            .books
            .iter_mut()
            .map(|book| (book.seat, book.take(0).expect("share")))
            .collect();
        let need = w.setup.d + 1;
        // A release rides in its seat's RATIFY, whose signature consensus
        // checks: what is left to verify is the share.
        g.bench_function(format!("verify-release/n{n}"), |b| {
            let (seat, s) = &releases[0];
            b.iter(|| verify_share(&pp, 0, *seat, black_box(&s.share), &s.salt, &s.path).unwrap())
        });
        g.bench_function(format!("combine/n{n}/{need}-releases"), |b| {
            b.iter(|| combine(&pp, 0, black_box(&releases[..need])).unwrap())
        });
        let s = combine(&pp, 0, &releases[..need]).unwrap();
        g.bench_function(format!("key-valid/n{n}"), |b| {
            b.iter(|| kem::key_valid(&pk, black_box(&s)))
        });
        let ct = kem::encrypt_with(&pk, &[0u8; 32], b"ad", &[3; 32]);
        g.bench_function(format!("encrypt/n{n}"), |b| {
            b.iter(|| kem::encrypt_with(&pk, black_box(&[0u8; 32]), b"ad", &[3; 32]))
        });
        g.bench_function(format!("decrypt/n{n}"), |b| {
            b.iter(|| kem::decrypt(&pk, &s, black_box(&ct), b"ad").unwrap())
        });
    }
    g.finish();
}

criterion_group! {
    name = benches;
    config = pqtr_bench::criterion();
    targets = field_and_ring, shamir, dealing, release
}
criterion_main!(benches);
