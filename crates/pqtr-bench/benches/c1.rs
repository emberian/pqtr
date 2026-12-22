//! pqtr-c1: 61/62-bit Z_q arithmetic, the negacyclic NTT of degree 4096,
//! Gaussian sampling, Shamir and Reed-Solomon on the radix-2 domain, V3S
//! proving and checking, DKG and Prep dealings, the identity-based KEM.
use criterion::{BatchSize, Throughput, criterion_group, criterion_main};
use pqtr_arith::ternary;
use pqtr_arith::zq62::Zq62;
use pqtr_bench::{CpuTime, Rng};
use pqtr_c1::dealing::{self, DealingSpec, Received};
use pqtr_c1::field::ModCtx;
use pqtr_c1::gauss::{GaussianSampler, ShakeRng};
use pqtr_c1::ibe::{self, MasterPubKey, Mpk};
use pqtr_c1::msg::trusted_setup;
use pqtr_c1::params::{C1Params, Setup};
use pqtr_c1::ring::{Poly, RingCtx};
use pqtr_c1::shamir::ShamirCtx;
use pqtr_c1::v3s::{self, Challenge, ChallengeInput, SessionId, SessionKind};
use std::hint::black_box;

type C = criterion::Criterion<CpuTime>;

fn setup_for(params: C1Params, n: usize) -> Setup {
    let f = (n - 1) / 3;
    Setup::try_new(params, n, f).unwrap_or_else(|_| Setup::outside_profile(params, n, f))
}

fn fq(rng: &mut Rng, q: u64, len: usize) -> Vec<u64> {
    (0..len).map(|_| rng.below(q)).collect()
}

fn field_and_ring(c: &mut C) {
    let mut rng = Rng(31);
    for params in [C1Params::P_R4096, C1Params::P_R4096_N2000] {
        let m = ModCtx::new(params.q);
        let ring = RingCtx::new(params);
        let mut g = c.benchmark_group(format!("c1/{}/field", params.name));
        let a = fq(&mut rng, params.q, 4096);
        let b2 = fq(&mut rng, params.q, 4096);
        g.bench_function("mul-4096", |b| {
            b.iter(|| {
                a.iter()
                    .zip(&b2)
                    .fold(0u64, |acc, (&x, &y)| m.add(acc, m.mul(x, y)))
            })
        });
        g.bench_function("inv", |b| b.iter(|| m.inv(black_box(a[1]))));
        g.bench_function("batch-inv-1024", |b| {
            b.iter(|| m.batch_inv(black_box(&a[..1024])))
        });
        g.finish();

        let mut g = c.benchmark_group(format!("c1/{}/ring", params.name));
        let p = Poly(a.clone());
        let p_hat = ring.ntt(&p);
        g.bench_function("ntt", |b| b.iter(|| ring.ntt(black_box(&p))));
        g.bench_function("inv-ntt", |b| b.iter(|| ring.inv_ntt(black_box(&p_hat))));
        g.bench_function("mul", |b| {
            b.iter(|| ring.mul(black_box(&p_hat), black_box(&p)))
        });
        g.bench_function("expand-a", |b| {
            b.iter(|| ring.expand_a(black_box(&[5; 32])))
        });
        g.bench_function("decomp", |b| b.iter(|| ring.decomp(black_box(&p))));
        g.bench_function("ctx-new", |b| b.iter(|| RingCtx::new(black_box(params))));
        g.finish();

        let mut g = c.benchmark_group(format!("c1/{}/gauss", params.name));
        for (name, sigma) in [
            ("sigma-4", 4.0),
            ("sigma-r", params.sigma_r),
            ("sigma-s-deal", params.sigma_s_deal),
            ("sigma-p-deal", params.sigma_p_deal),
        ] {
            let sampler = GaussianSampler::new(sigma);
            g.throughput(Throughput::Elements(params.d as u64));
            g.bench_function(format!("sample-poly/{name}"), |b| {
                b.iter_batched_ref(
                    || ShakeRng::from_parts(&[b"bench-gauss"]),
                    |r| sampler.sample_poly(m, params.d, r),
                    BatchSize::SmallInput,
                )
            });
        }
        g.finish();
    }
}

fn shamir(c: &mut C) {
    let mut rng = Rng(32);
    let mut g = c.benchmark_group("c1/shamir");
    for (params, n) in [
        (C1Params::P_R4096, 100usize),
        (C1Params::P_R4096_N2000, 2000),
    ] {
        let setup = setup_for(params, n);
        let sh = ShamirCtx::new(params.q, n);
        let degree = setup.degree();
        let secrets = fq(&mut rng, params.q, 64);
        // 64 coordinates: coefficient sampling and one FFT each.
        g.bench_function(format!("share-64-coords/n{n}/deg{degree}"), |b| {
            b.iter_batched_ref(
                || ShakeRng::from_parts(&[b"bench-share"]),
                |r| sh.share_with_coeffs(black_box(&secrets), degree, r),
                BatchSize::SmallInput,
            )
        });
        let parties: Vec<usize> = (0..degree + 1).collect();
        g.bench_function(format!("lagrange-at-zero/{}", degree + 1), |b| {
            b.iter(|| sh.lagrange_at_zero(black_box(&parties)))
        });
        // A ring element (4096 columns) from degree + 1 rows, and with errors from a quorum.
        let d = params.d;
        let mut r = ShakeRng::from_parts(&[b"bench-rows"]);
        let poly_secret = fq(&mut rng, params.q, d);
        let rows = sh.share(&poly_secret, degree, &mut r);
        let refs: Vec<&[u64]> = rows.iter().map(|v| &v[..]).collect();
        g.bench_function(format!("interpolate-at-zero/n{n}/4096-cols"), |b| {
            b.iter(|| {
                sh.interpolate_at_zero(&parties, black_box(&refs[..degree + 1]))
                    .unwrap()
            })
        });
        if n <= 100 {
            let quorum = setup.quorum();
            let all: Vec<usize> = (0..quorum).collect();
            let seed = [7u8; 32];
            g.bench_function(
                format!("decode-interleaved/n{n}/{quorum}-rows/clean"),
                |b| {
                    b.iter(|| {
                        sh.decode_interleaved(
                            degree,
                            setup.agree_min(),
                            &all,
                            black_box(&refs[..quorum]),
                            &seed,
                        )
                        .unwrap()
                    })
                },
            );
            // Four signers off the polynomial among quorum + 4, as in the release measurements.
            let with_bad = quorum + 4;
            let more: Vec<usize> = (0..with_bad).collect();
            let mut bad_rows = rows.clone();
            for i in 0..4 {
                bad_rows[5 * i + 1][17] ^= 1;
            }
            let bad_refs: Vec<&[u64]> = bad_rows.iter().map(|v| &v[..]).collect();
            g.bench_function(
                format!("decode-interleaved/n{n}/{with_bad}-rows/4-off"),
                |b| {
                    b.iter(|| {
                        sh.decode_interleaved(
                            degree,
                            setup.agree_min(),
                            &more,
                            black_box(&bad_refs[..with_bad]),
                            &seed,
                        )
                        .unwrap()
                    })
                },
            );
            let xs: Vec<u64> = (0..with_bad).map(|i| sh.alphas[i]).collect();
            let ys: Vec<u64> = (0..with_bad).map(|i| bad_rows[i][17]).collect();
            g.bench_function(format!("gao-decode/n{n}/{with_bad}-points/4-off"), |b| {
                b.iter(|| {
                    sh.gao_decode(black_box(&xs), black_box(&ys), degree + 1)
                        .unwrap()
                })
            });
        }
    }
    g.finish();
}

fn v3s_parts(c: &mut C) {
    let mut rng = Rng(33);
    let mut g = c.benchmark_group("c1/v3s");
    g.sample_size(10);
    let params = C1Params::P_R4096;
    let zq = Zq62::new(params.q);
    let session = SessionId {
        kind: SessionKind::Prep,
        chain: 1,
        epoch: 1,
        pool: 0,
    };
    for dim in [params.d, 2 * params.d] {
        let mut ctr = 0u64;
        // A fresh root each time, as for each dealing a validator receives.
        g.bench_function(format!("challenge-derive/384x{dim}"), |b| {
            b.iter(|| {
                ctr += 1;
                let mut root = [0u8; 32];
                root[..8].copy_from_slice(&ctr.to_le_bytes());
                Challenge::derive(&ChallengeInput {
                    session: &session,
                    block: 0,
                    dealer: 1,
                    root: &root,
                    rows: 384,
                    dim,
                })
            })
        });
        let ch = Challenge::derive(&ChallengeInput {
            session: &session,
            block: 0,
            dealer: 1,
            root: &[9; 32],
            rows: 384,
            dim,
        });
        let x = fq(&mut rng, params.q, dim);
        g.bench_function(format!("apply-mod-q/384x{dim}"), |b| {
            b.iter(|| ternary::apply(zq, ch.entries(), dim, black_box(&x)))
        });
    }
    g.finish();
}

fn dealings(c: &mut C) {
    let mut g = c.benchmark_group("c1/dealing");
    g.sample_size(10);
    let params = C1Params::P_R4096;
    let n = 100;
    let setup = setup_for(params, n);
    let (roster, keys) = trusted_setup(n, &[7; 32]);
    let sh = ShamirCtx::new(params.q, n);
    for (label, spec) in [
        ("dkg", DealingSpec::dkg(&setup)),
        ("prep", DealingSpec::prep(&setup, 0)),
    ] {
        let dealer = spec.dealers[0];
        let recipient = (dealer + 1) % n;
        g.bench_function(format!("{label}/sample-secrets/n{n}"), |b| {
            b.iter_batched_ref(
                || ShakeRng::from_parts(&[b"bench-secrets"]),
                |r| dealing::sample_secrets(&spec, &sh, r),
                BatchSize::SmallInput,
            )
        });
        let mut r = ShakeRng::from_parts(&[b"bench-deal", label.as_bytes()]);
        let secrets = dealing::sample_secrets(&spec, &sh, &mut r);
        g.bench_function(format!("{label}/deal/n{n}"), |b| {
            b.iter_batched_ref(
                || ShakeRng::from_parts(&[b"bench-deal-rng"]),
                |r| {
                    dealing::deal(
                        &spec,
                        &sh,
                        &keys[dealer],
                        black_box(&secrets),
                        None,
                        [0; 32],
                        r,
                    )
                },
                BatchSize::SmallInput,
            )
        });
        let dealt = dealing::deal(&spec, &sh, &keys[dealer], &secrets, None, [0; 32], &mut r);
        // The header checks (the harness keeps the signature's verdict), the envelope, and
        // both blocks with their challenge matrices.
        g.bench_function(format!("{label}/receive/n{n}"), |b| {
            b.iter(|| {
                let got = dealing::receive(
                    &spec,
                    &sh,
                    &roster,
                    &keys[recipient],
                    &dealt.header,
                    Some(&dealt.envelopes[recipient]),
                );
                assert!(matches!(got, Received::Accepted(_)));
            })
        });
        g.bench_function(format!("{label}/header-valid/n{n}"), |b| {
            b.iter(|| {
                assert!(dealing::header_valid(
                    &spec,
                    &sh,
                    &roster,
                    black_box(&dealt.header)
                ))
            })
        });
        // One V3S block on its own: prove, then one party's check.
        let block = spec.blocks[0];
        g.bench_function(format!("{label}/v3s-deal-block0/n{n}"), |b| {
            b.iter_batched_ref(
                || ShakeRng::from_parts(&[b"bench-v3s"]),
                |r| {
                    v3s::deal(
                        &block,
                        &sh,
                        &spec.session,
                        0,
                        dealer,
                        black_box(&secrets[0]),
                        r,
                    )
                },
                BatchSize::SmallInput,
            )
        });
        let (proof, openings) =
            v3s::deal(&block, &sh, &spec.session, 0, dealer, &secrets[0], &mut r);
        g.bench_function(format!("{label}/v3s-verify-opening-block0/n{n}"), |b| {
            b.iter(|| {
                v3s::verify_opening(
                    &block,
                    &sh,
                    &spec.session,
                    0,
                    dealer,
                    recipient,
                    black_box(&proof),
                    &openings[recipient],
                )
                .unwrap()
            })
        });
    }
    g.finish();
}

fn kem(c: &mut C) {
    let mut g = c.benchmark_group("c1/ibe");
    let params = C1Params::P_R4096;
    let ring = RingCtx::new(params);
    let setup = Setup::outside_profile(params, 4, 1);
    // A master key whose trapdoor one party holds, as the crate's own round-trip test builds it.
    let mut rng = ShakeRng::from_parts(&[b"bench/central-keygen"]);
    let sampler = GaussianSampler::new(4.0);
    let s = sampler.sample_poly(ring.m, ring.d, &mut rng);
    let s_prime = sampler.sample_poly(ring.m, ring.d, &mut rng);
    let (rho_a, rho_t) = (rng.next_bytes32(), rng.next_bytes32());
    let a = ring.expand_a(&rho_a);
    let pb0 = ring.add(&ring.mul(&a, &s), &s_prime);
    let b_poly = ring.sub(&ring.constant(ring.m.reduce_u64(params.beta())), &pb0);
    let key = MasterPubKey {
        rho_a,
        rho_t,
        b: b_poly,
    };
    g.bench_function("mpk-new", |b| {
        b.iter(|| Mpk::new(&ring, black_box(key.clone())))
    });
    let mpk = Mpk::new(&ring, key);
    let id = b"chain/epoch/height/outcome";
    let msg = [0u8; 32];
    g.bench_function("encrypt", |b| {
        b.iter(|| ibe::encrypt_with_seed(&ring, &mpk, id, black_box(&msg), b"aad", [9; 32]))
    });
    let ct = ibe::encrypt_with_seed(&ring, &mpk, id, &msg, b"aad", [9; 32]);
    g.bench_function("extract-with-trapdoor", |b| {
        b.iter_batched_ref(
            || ShakeRng::from_parts(&[b"bench-extract"]),
            |r| ibe::extract_with_trapdoor(&ring, &mpk, &s, id, r),
            BatchSize::SmallInput,
        )
    });
    let idk = ibe::extract_with_trapdoor(&ring, &mpk, &s, id, &mut rng);
    g.bench_function("key-valid", |b| {
        b.iter(|| ibe::key_valid(&ring, &mpk, setup.b_z(), id, black_box(&idk)).unwrap())
    });
    g.bench_function("decrypt", |b| {
        b.iter(|| ibe::decrypt(&ring, &mpk, setup.b_z(), id, &idk, black_box(&ct), b"aad").unwrap())
    });
    let posted = idk.to_posted_bytes(&ring);
    g.bench_function("posted-key-parse", |b| {
        b.iter(|| ibe::IdentityKey::from_posted_bytes(&ring, &mpk, id, black_box(&posted)).unwrap())
    });
    g.finish();
}

criterion_group! {
    name = benches;
    config = pqtr_bench::criterion();
    targets = field_and_ring, shamir, v3s_parts, dealings, kem
}
criterion_main!(benches);
