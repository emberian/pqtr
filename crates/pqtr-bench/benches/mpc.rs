//! pqtr-mpc: GF(3329) and GF(3329^13) arithmetic, the ML-KEM NTT, Shamir and
//! Reed-Solomon helpers, libcrux ML-KEM-768, key generation and release.
use criterion::{BatchSize, criterion_group, criterion_main};
use libcrux_ml_kem::mlkem768 as kem;
use pqtr_bench::{CpuTime, Rng};
use pqtr_mpc::ext::{Ext, dot_ext};
use pqtr_mpc::field::{F, Q};
use pqtr_mpc::{Honest, Params, ring, sharing};
use std::hint::black_box;

type C = criterion::Criterion<CpuTime>;

fn felts(rng: &mut Rng, len: usize) -> Vec<F> {
    (0..len).map(|_| F(rng.below(Q as u64) as u16)).collect()
}

fn exts(rng: &mut Rng, len: usize) -> Vec<Ext> {
    (0..len)
        .map(|_| Ext(std::array::from_fn(|_| F(rng.below(Q as u64) as u16))))
        .collect()
}

fn field(c: &mut C) {
    let mut rng = Rng(11);
    let mut g = c.benchmark_group("mpc/field");
    let a = felts(&mut rng, 4096);
    let b2 = felts(&mut rng, 4096);
    g.bench_function("mul-4096", |b| {
        b.iter(|| a.iter().zip(&b2).fold(F(0), |acc, (&x, &y)| acc + x * y))
    });
    g.bench_function("dot-4096", |b| {
        b.iter(|| sharing::dot(black_box(&a), black_box(&b2)))
    });
    g.bench_function("inv", |b| b.iter(|| black_box(a[1]).inv()));
    let x = exts(&mut rng, 256);
    let y = exts(&mut rng, 256);
    g.bench_function("ext-mul-256", |b| {
        b.iter(|| {
            x.iter()
                .zip(&y)
                .fold(Ext::ZERO, |acc, (&p, &q)| acc + p * q)
        })
    });
    g.bench_function("ext-dot-256", |b| {
        b.iter(|| dot_ext(black_box(&x), black_box(&y)))
    });
    g.bench_function("ext-inv", |b| b.iter(|| black_box(x[0]).inv()));
    g.bench_function("dot-base-ext-100", |b| {
        b.iter(|| sharing::dot_base_ext(black_box(&a[..100]), black_box(&x[..100])))
    });
    g.bench_function("ext-sample-shake-64", |b| {
        b.iter(|| Ext::sample_shake(b"bench", &[black_box(&[1u8; 32])], 64))
    });
    g.finish();
}

fn rings(c: &mut C) {
    let mut rng = Rng(12);
    let mut g = c.benchmark_group("mpc/ring");
    let poly = felts(&mut rng, 256);
    let se = felts(&mut rng, 1536);
    g.bench_function("ntt-256", |b| {
        b.iter_batched_ref(|| poly.clone(), |p| ring::ntt(p), BatchSize::SmallInput)
    });
    g.bench_function("inverse-256", |b| {
        b.iter_batched_ref(|| poly.clone(), |p| ring::inverse(p), BatchSize::SmallInput)
    });
    g.bench_function("matrix-expand", |b| {
        b.iter(|| ring::Matrix::expand(black_box([3; 32])))
    });
    let m = ring::Matrix::expand([3; 32]);
    // t = A s + e: three NTTs of s, three of e, and nine base multiplications.
    g.bench_function("matrix-apply", |b| {
        b.iter_batched_ref(|| se.clone(), |v| m.apply(v), BatchSize::SmallInput)
    });
    let mut bytes = [0u8; 1152];
    g.bench_function("encode-768", |b| {
        b.iter(|| ring::encode(black_box(&se[..768]), &mut bytes))
    });
    ring::encode(&se[..768], &mut bytes);
    let mut out = vec![F(0); 768];
    g.bench_function("decode-768", |b| {
        b.iter(|| ring::decode_canonical(black_box(&bytes), &mut out))
    });
    g.finish();
}

fn shamir(c: &mut C) {
    let mut rng = Rng(13);
    let mut g = c.benchmark_group("mpc/sharing");
    for n in [16usize, 100, 2000] {
        let f = (n - 1) / 3;
        let xs = sharing::parties(n);
        let randomizer = felts(&mut rng, f);
        g.bench_function(format!("shamir-shares/n{n}"), |b| {
            b.iter(|| sharing::shamir_shares(F(5), black_box(&randomizer), &xs))
        });
        g.bench_function(format!("weights/{}", f + 1), |b| {
            b.iter(|| sharing::weights(black_box(&xs[..f + 1])))
        });
        // Extend f + 1 shares to all n points: the matrix, then one row of shares through it.
        g.bench_function(format!("interpolate-matrix/n{n}"), |b| {
            b.iter(|| sharing::interpolate(black_box(&xs[..f + 1]), &xs[f + 1..]))
        });
        g.bench_function(format!("parity-checks/n{n}"), |b| {
            b.iter(|| sharing::rs_parity_checks(black_box(&xs), f + 1))
        });
        // Release decodes 768 rows; each row is one call. A clean row and one with f/2 errors.
        let row = sharing::shamir_shares(F(9), &randomizer, &xs);
        let mut bad = row.clone();
        for i in 0..(n - f - 1) / 2 {
            bad[3 * i % n] = bad[3 * i % n] + F(1);
        }
        g.bench_function(format!("rs-decode-row/n{n}/clean"), |b| {
            b.iter(|| sharing::rs_decode_row_f(&xs, f + 1, &[F(0)], black_box(&row)).unwrap())
        });
        if n <= 100 {
            g.bench_function(format!("rs-decode-row/n{n}/max-errors"), |b| {
                b.iter(|| sharing::rs_decode_row_f(&xs, f + 1, &[F(0)], black_box(&bad)).unwrap())
            });
            let combined: Vec<Ext> = bad.iter().map(|&v| Ext::from_base(v)).collect();
            g.bench_function(format!("rs-locate-ext/n{n}/max-errors"), |b| {
                b.iter(|| sharing::rs_locate_errors_ext(&xs, f + 1, black_box(&combined)).unwrap())
            });
        }
    }
    g.finish();
}

fn mlkem(c: &mut C) {
    let mut g = c.benchmark_group("mpc/mlkem768");
    let kp = kem::generate_key_pair([5; 64]);
    let (ct, _) = kem::encapsulate(kp.public_key(), [6; 32]);
    g.bench_function("keygen", |b| {
        b.iter(|| kem::generate_key_pair(black_box([5; 64])))
    });
    g.bench_function("encaps", |b| {
        b.iter(|| kem::encapsulate(kp.public_key(), black_box([6; 32])))
    });
    g.bench_function("decaps", |b| {
        b.iter(|| kem::decapsulate(kp.private_key(), black_box(&ct)))
    });
    g.bench_function("validate-pk", |b| {
        b.iter(|| kem::validate_public_key(black_box(kp.public_key())))
    });
    g.finish();
}

fn protocol(c: &mut C) {
    let mut g = c.benchmark_group("mpc/protocol");
    g.sample_size(10);
    // Whole simulated network, all n parties in one process, including n ML-DSA key generations.
    for (n, keys) in [(4usize, 1usize), (16, 1), (16, 8)] {
        let p = Params::new(n).unwrap();
        let rhos = vec![[7u8; 32]; keys];
        g.bench_function(format!("generate/n{n}/keys{keys}"), |b| {
            b.iter(|| p.generate_keys(black_box(&rhos), &mut Honest).unwrap())
        });
    }
    for n in [16usize, 100] {
        let p = Params::new(n).unwrap();
        let key = p.generate([7; 32]);
        g.bench_function(format!("release/n{n}/all-votes"), |b| {
            b.iter(|| p.release(black_box(&key.ek), &key.anchor, &key.shares).unwrap())
        });
        // The fewest valid votes that release: degree + 1, each checked against its anchor.
        g.bench_function(format!("release/n{n}/fewest-votes"), |b| {
            b.iter(|| {
                p.release(black_box(&key.ek), &key.anchor, &key.shares[..p.threshold()])
                    .unwrap()
            })
        });
    }
    g.finish();
}

criterion_group! {
    name = benches;
    config = pqtr_bench::criterion();
    targets = field, rings, shamir, mlkem, protocol
}
criterion_main!(benches);
