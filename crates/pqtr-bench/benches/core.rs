//! pqtr-core: Keccak and SHAKE throughput, Merkle trees and proofs, body
//! sealing, ML-DSA-65.
use criterion::{BatchSize, Throughput, criterion_group, criterion_main};
use pqtr_bench::{CpuTime, Rng};
use pqtr_core::shake_lanes::ShakeLanes;
use pqtr_core::{Hash, body, keccak, merkle, sha3_256, shake256, sig};
use std::hint::black_box;

type C = criterion::Criterion<CpuTime>;

fn hashing(c: &mut C) {
    let mut rng = Rng(1);
    let mut g = c.benchmark_group("core/keccak256");
    for len in [32usize, 64, 136, 1024, 102_400] {
        let mut data = vec![0u8; len];
        rng.fill(&mut data);
        g.throughput(Throughput::Bytes(len as u64));
        g.bench_function(format!("{len}B"), |b| {
            b.iter(|| keccak(&[black_box(&data)]))
        });
    }
    g.finish();
    let mut g = c.benchmark_group("core/sha3_256");
    let data: [u8; 1024] = rng.bytes();
    g.throughput(Throughput::Bytes(1024));
    g.bench_function("1024B", |b| b.iter(|| sha3_256(&[black_box(&data)])));
    g.finish();
    let mut g = c.benchmark_group("core/shake256");
    for out_len in [32usize, 1088, 1 << 20] {
        let mut out = vec![0u8; out_len];
        let seed: [u8; 32] = rng.bytes();
        g.throughput(Throughput::Bytes(out_len as u64));
        g.bench_function(format!("squeeze-{out_len}B"), |b| {
            b.iter(|| shake256(&[b"bench", black_box(&seed)], &mut out))
        });
    }
    g.finish();
    // Independent streams side by side: `portable` squeezes each lane with the
    // scalar Keccak, `vector` with the four-way (AVX2) or two-way (NEON) one.
    // Throughput counts the bytes of all lanes.
    let mut g = c.benchmark_group("core/shake-lanes");
    for (lanes, len) in [(4usize, 1088usize), (4, 786_432)] {
        let seeds: Vec<[u8; 63]> = (0..lanes).map(|_| rng.bytes()).collect();
        let inputs: Vec<&[u8]> = seeds.iter().map(|s| s.as_slice()).collect();
        let mut bufs = vec![vec![0u8; len]; lanes];
        g.throughput(Throughput::Bytes((lanes * len) as u64));
        for (name, make) in [
            (
                "portable",
                ShakeLanes::portable as fn(&[&[u8]]) -> ShakeLanes,
            ),
            ("vector", ShakeLanes::new),
        ] {
            g.bench_function(format!("x{lanes}-{len}B/{name}"), |b| {
                b.iter(|| {
                    let mut s = make(black_box(&inputs));
                    let mut outs: Vec<&mut [u8]> =
                        bufs.iter_mut().map(|v| v.as_mut_slice()).collect();
                    s.fill(&mut outs);
                })
            });
        }
    }
    g.finish();
}

fn leaves(n: usize) -> Vec<Hash> {
    (0..n as u32)
        .map(|i| merkle::leaf(&i.to_le_bytes()))
        .collect()
}

fn trees(c: &mut C) {
    let mut g = c.benchmark_group("core/merkle");
    let (a, b2): (Hash, Hash) = (Rng(2).bytes(), Rng(3).bytes());
    g.bench_function("leaf-64B", |b| {
        b.iter(|| merkle::leaf(black_box(&[7u8; 64])))
    });
    // A node is one Keccak call over a 12-byte tag and two hashes.
    g.bench_function("node", |b| {
        b.iter(|| keccak(&[b"pqtr/v1/node", black_box(&a), black_box(&b2)]))
    });
    for n in [100usize, 2000, 16_384, 100_000] {
        let lv = leaves(n);
        g.throughput(Throughput::Elements(n as u64));
        g.bench_function(format!("build/{n}"), |b| {
            b.iter_batched(
                || lv.clone(),
                |l| merkle::Tree::new(l).unwrap().root(),
                BatchSize::LargeInput,
            )
        });
    }
    g.throughput(Throughput::Elements(1));
    for (n, ks) in [(100usize, &[67usize][..]), (2000, &[1334, 1][..])] {
        let lv = leaves(n);
        let tree = merkle::Tree::new(lv.clone()).unwrap();
        let root = tree.root();
        let path = tree.path(n as u32 / 2).unwrap();
        g.bench_function(format!("path/{n}"), |b| {
            b.iter(|| tree.path(black_box(n as u32 / 2)))
        });
        g.bench_function(format!("path-verify/{n}"), |b| {
            b.iter(|| assert!(path.verify(&root, n as u32, lv[n / 2])))
        });
        // The first k leaves of a pseudorandom order, ascending.
        let mut order: Vec<u32> = (0..n as u32).collect();
        let mut rng = Rng(n as u64);
        for i in (1..n).rev() {
            order.swap(i, rng.below(i as u64 + 1) as usize);
        }
        for &k in ks {
            let mut set = order[..k].to_vec();
            set.sort();
            let proof = tree.multiproof(&set).unwrap();
            let given: Vec<(u32, Hash)> = set.iter().map(|&i| (i, lv[i as usize])).collect();
            g.bench_function(format!("multiproof/{k}-of-{n}"), |b| {
                b.iter(|| tree.multiproof(black_box(&set)))
            });
            g.bench_function(format!("multiproof-root/{k}-of-{n}"), |b| {
                b.iter(|| {
                    assert_eq!(
                        merkle::multiproof_root(n as u32, &given, &proof),
                        Some(root)
                    )
                })
            });
        }
    }
    g.finish();
}

fn sealing(c: &mut C) {
    let mut g = c.benchmark_group("core/body");
    for len in [32usize, 1024, 65_536] {
        let msg = vec![5u8; len];
        let key = [9u8; 32];
        let sealed = body::seal(&key, b"aad", &msg).unwrap();
        g.throughput(Throughput::Bytes(len as u64));
        g.bench_function(format!("seal/{len}B"), |b| {
            b.iter(|| body::seal(&key, b"aad", black_box(&msg)))
        });
        g.bench_function(format!("open/{len}B"), |b| {
            b.iter(|| body::open(&key, b"aad", black_box(&sealed)))
        });
    }
    g.finish();
}

fn signatures(c: &mut C) {
    let mut g = c.benchmark_group("core/mldsa65");
    let (vk, sk) = sig::keygen(&[7; 32]);
    let d = keccak(&[b"bench"]);
    let s = sk.sign(b"ctx", &d);
    let vk_bytes = vk.bytes();
    g.bench_function("keygen", |b| b.iter(|| sig::keygen(black_box(&[7; 32]))));
    g.bench_function("sign", |b| b.iter(|| sk.sign(b"ctx", black_box(&d))));
    g.bench_function("verify", |b| {
        b.iter(|| assert!(vk.verify(b"ctx", black_box(&d), &s)))
    });
    g.bench_function("vk-from-bytes", |b| {
        b.iter(|| sig::VerifyKey::from_bytes(black_box(&vk_bytes)))
    });
    g.finish();
}

criterion_group! {
    name = benches;
    config = pqtr_bench::criterion();
    targets = hashing, trees, sealing, signatures
}
criterion_main!(benches);
