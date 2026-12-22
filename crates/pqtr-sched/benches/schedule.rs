use criterion::{BatchSize, Criterion, SamplingMode, criterion_group, criterion_main};
use libcrux_ml_kem::mlkem768 as kem;
use pqtr_sched::{
    Access, Commitment, Decision, Epoch, Evidence, Formula, Kind, LinearPolicy, Master,
    PublishedKey, Release, Resolution, Resolver, Roster, Slot, SumRelease, Tag, seal_branches,
};
use std::{hint::black_box, time::Duration};

const SLOT: Slot = Slot {
    chain_id: 1,
    epoch: 0,
    round: 0,
    outcome: 0,
};
const GUARDIANS: Slot = Slot {
    chain_id: 2,
    ..SLOT
};
const MSG: [u8; 32] = [42; 32];
const CTX: &[u8] = b"auction";

/// Singleton epochs; releases for the first `released` members.
fn roster(
    slot: Slot,
    n: usize,
    released: usize,
) -> (Vec<(Commitment, PublishedKey)>, Vec<Release>) {
    let mut members = Vec::new();
    let mut releases = Vec::new();
    for j in 0..n {
        let m = Master::generate().unwrap();
        let e = m.commit(j as u32, &[slot.into()]).unwrap();
        members.push((e.commitment(), e.publish(slot.into()).unwrap()));
        if j < released {
            releases.push(m.release(&e, slot.into()).unwrap())
        }
    }
    (members, releases)
}

fn bench_access(
    c: &mut criterion::BenchmarkGroup<'_, criterion::measurement::WallTime>,
    name: &str,
    access: &Access,
    releases: &[Release],
) {
    let ct = access.encrypt(CTX, &MSG).unwrap();
    assert_eq!(access.decrypt(CTX, &ct, releases).unwrap(), MSG);
    assert!(access.decrypt(CTX, &ct, &releases[1..]).is_err());
    println!("{name} wraps={} bytes={}", access.wraps(), ct.len());
    c.bench_function(format!("encrypt/{name}"), |b| {
        b.iter(|| access.encrypt(CTX, black_box(&MSG)).unwrap())
    });
    c.bench_function(format!("decrypt/{name}"), |b| {
        b.iter(|| access.decrypt(CTX, black_box(&ct), releases).unwrap())
    });
}

fn messages(c: &mut Criterion) {
    let mut messages = c.benchmark_group("messages");
    messages.sampling_mode(SamplingMode::Flat);
    for n in [16, 32, 100, 128, 2000] {
        let t = n * 2 / 3 + 1;
        let (members, releases) = roster(SLOT, n, t);
        let access = Access::threshold(SLOT, t, &members).unwrap();
        bench_access(&mut messages, &n.to_string(), &access, &releases);
    }
    // 2 of 3 personal guardians on their own chain AND 67 of 100 validators.
    let (g, g_rel) = roster(GUARDIANS, 3, 2);
    let (v, v_rel) = roster(SLOT, 100, 67);
    let access = Access::new(
        vec![
            Roster::new(GUARDIANS, &g).unwrap(),
            Roster::new(SLOT, &v).unwrap(),
        ],
        &Formula::all(vec![Formula::roster(0, 2, 3), Formula::roster(1, 67, 100)]),
    )
    .unwrap();
    let releases: Vec<Release> = g_rel.into_iter().chain(v_rel).collect();
    bench_access(&mut messages, "2of3+67of100", &access, &releases);
    messages.finish();
}

fn epochs(c: &mut Criterion) {
    let mut epoch = c.benchmark_group("epoch");
    epoch.sampling_mode(SamplingMode::Flat);
    let m = Master::generate().unwrap();
    for n in [10_000, 100_000] {
        let tags: Vec<Tag> = (0..n)
            .map(|i| {
                Tag::round(Slot {
                    round: i / 2,
                    outcome: (i % 2) as u32,
                    ..SLOT
                })
            })
            .collect();
        epoch.bench_function(format!("commit/{n}"), |b| {
            b.iter(|| m.commit(1, black_box(&tags)).unwrap())
        });
        let e = m.commit(1, &tags).unwrap();
        let r = m.release(&e, SLOT.into()).unwrap();
        let root = e.commitment();
        println!(
            "slots={n} depth={} release_bytes={}",
            r.path.siblings.len(),
            r.encode().unwrap().len()
        );
        epoch.bench_function(format!("verify/{n}"), |b| {
            b.iter(|| black_box(&r).verify(black_box(&root), SLOT.into()).unwrap())
        });
    }
    // Resolve 1,000 two-outcome lanes, in order and in a scattered order:
    // time per resolve, and the size of the punctured state afterwards.
    let tags: Vec<Tag> = (0..2000)
        .map(|i| {
            Tag::round(Slot {
                round: i / 2,
                outcome: (i % 2) as u32,
                ..SLOT
            })
        })
        .collect();
    let e = m.commit(1, &tags).unwrap();
    // One chain decides every lane for outcome 0 at height 1.
    struct Named;
    impl Evidence for Named {
        fn kind(&self) -> Kind {
            Kind::OwnChain
        }
        fn outcome(&self, _: &[u8], _: Tag, _: &[u8]) -> Option<u32> {
            Some(0)
        }
    }
    let mut chain = Resolver::new(SLOT.chain_id, SLOT.epoch);
    for l in 0..1000u64 {
        let res = Resolution {
            kind: Kind::OwnChain,
            outcomes: 2,
            deadline: 10,
            verifier: vec![],
        };
        chain.found(l, res).unwrap();
        chain.submit(Kind::OwnChain, l, 1, &[], &Named).unwrap();
    }
    chain.commit(1).unwrap();
    let decisions: Vec<Decision> = (0..1000u64)
        .map(|l| chain.decision(Kind::OwnChain, l).unwrap())
        .collect();
    for (name, order) in [
        ("in-order", (0..1000u64).collect::<Vec<_>>()),
        (
            "scattered",
            (0..1000u64).map(|i| (i * 617) % 1000).collect(),
        ),
    ] {
        let mut p = Master::import(&m.export()).unwrap();
        for &l in &order {
            p.resolve(&e, &decisions[l as usize]).unwrap();
        }
        println!(
            "resolve-{name}: nodes={} state_bytes={}",
            p.nodes(),
            p.export().len()
        );
    }
    epoch.bench_function("resolve", |b| {
        b.iter_batched(
            || Master::import(&m.export()).unwrap(),
            |mut p| p.resolve(&e, &decisions[350]).unwrap(),
            BatchSize::SmallInput,
        )
    });
    epoch.finish();
}

fn extensions(c: &mut Criterion) {
    let mut g = c.benchmark_group("extensions");
    g.sampling_mode(SamplingMode::Flat);
    let (n, t) = (100, 67);
    let (members, releases) = roster(SLOT, n, t);
    let access = Access::threshold(SLOT, t, &members).unwrap();
    let seed = [7u8; 64];
    let pk = *kem::generate_key_pair(seed).pk();
    let ct = access.encrypt_to(CTX, &pk, &MSG).unwrap();
    assert_eq!(access.decrypt_as(CTX, &ct, &releases, &seed).unwrap(), MSG);
    println!("recipient/100 bytes={}", ct.len());
    g.bench_function("encrypt_to/100", |b| {
        b.iter(|| access.encrypt_to(CTX, &pk, black_box(&MSG)).unwrap())
    });
    g.bench_function("decrypt_as/100", |b| {
        b.iter(|| {
            access
                .decrypt_as(CTX, black_box(&ct), &releases, &seed)
                .unwrap()
        })
    });

    // Three branches of one lane at n = 100.
    let lane: Vec<Tag> = (0..3)
        .map(|o| {
            Tag::round(Slot {
                round: 9,
                outcome: o,
                ..SLOT
            })
        })
        .collect();
    let ops: Vec<(Master, Epoch)> = (0..n)
        .map(|j| {
            let m = Master::generate().unwrap();
            let e = m.commit(j as u32, &lane).unwrap();
            (m, e)
        })
        .collect();
    let branches: Vec<Access> = lane
        .iter()
        .map(|&tg| {
            let mem: Vec<_> = ops
                .iter()
                .map(|(_, e)| (e.commitment(), e.publish(tg).unwrap()))
                .collect();
            Access::threshold(tg, t, &mem).unwrap()
        })
        .collect();
    let refs: Vec<&Access> = branches.iter().collect();
    let payloads = [Some(&MSG[..]), None, Some(&MSG[..16])];
    let cts = seal_branches(&refs, CTX, &payloads, None).unwrap();
    println!("branches/3x100 bytes_each={}", cts[0].len());
    g.bench_function("seal_branches/3x100", |b| {
        b.iter(|| seal_branches(&refs, CTX, black_box(&payloads), None).unwrap())
    });
    g.finish();

    let mut lin = c.benchmark_group("linear");
    lin.sampling_mode(SamplingMode::Flat);
    let ticks = 256;
    for (n, batch) in [(16usize, 100usize), (100, 100)] {
        let t = (n - 1) / 3 + 1;
        let agg = Tag::new(Kind::Aggregate, Slot { round: 1, ..SLOT });
        let ops: Vec<(Master, Epoch)> = (0..n)
            .map(|j| {
                let m = Master::generate().unwrap();
                let e = m.commit(j as u32, &[agg]).unwrap();
                (m, e)
            })
            .collect();
        let mem: Vec<_> = ops
            .iter()
            .map(|(_, e)| (e.commitment(), e.publish(agg).unwrap()))
            .collect();
        let policy = LinearPolicy::new(agg, t, ticks, &mem).unwrap();
        let x: Vec<u32> = (0..ticks as u32).collect();
        let orders: Vec<Vec<u8>> = (0..batch).map(|_| policy.seal(CTX, &x).unwrap()).collect();
        let refs: Vec<&[u8]> = orders.iter().map(|o| o.as_slice()).collect();
        // The lane's block lists the batch; members sum against its decision.
        let fix = |batch: &[&[u8]]| {
            let mut chain = Resolver::new(SLOT.chain_id, SLOT.epoch);
            chain.found_aggregate(agg.lane(), 10, &policy).unwrap();
            chain.submit_batch(1, &policy, CTX, batch).unwrap();
            chain.commit(1).unwrap();
            chain.decision(Kind::Aggregate, agg.lane()).unwrap()
        };
        let decision = fix(&refs);
        println!("linear/{n} t={t} order_bytes={}", policy.order_len());
        lin.bench_function(format!("seal/{n}x{ticks}"), |b| {
            b.iter(|| policy.seal(CTX, black_box(&x)).unwrap())
        });
        lin.bench_function(format!("release_sum/{n}x{ticks}/batch{batch}"), |b| {
            b.iter_batched(
                || Master::import(&ops[0].0.export()).unwrap(),
                |mut m| {
                    m.release_sum(&ops[0].1, &policy, CTX, &refs, &decision)
                        .unwrap()
                },
                BatchSize::SmallInput,
            )
        });
        let sums: Vec<SumRelease> = ops
            .iter()
            .map(|(m, e)| {
                Master::import(&m.export())
                    .unwrap()
                    .release_sum(e, &policy, CTX, &refs, &decision)
                    .unwrap()
            })
            .collect();
        let want: Vec<u32> = x.iter().map(|&v| v * batch as u32).collect();
        assert_eq!(policy.combine(CTX, &refs, &sums).unwrap(), want);
        lin.bench_function(format!("combine/{n}x{ticks}/batch{batch}"), |b| {
            b.iter(|| policy.combine(CTX, &refs, black_box(&sums)).unwrap())
        });
        // The worst correctable case: (n - t) / 2 wrong sums. A sum is
        // signed, so a wrong one is its member's own: here the builder
        // alters those members' padded shares in the first order (a word
        // that is 0 becomes 1, any other becomes 0) and they sum what they
        // were given.
        let mut altered = orders.clone();
        let wrap = 1088 + 4 * ticks;
        let wraps_at = policy.order_len() - n * wrap;
        for j in 0..(n - t) / 2 {
            let at = wraps_at + j * wrap + 1088;
            let zero = altered[0][at..at + 4] == [0; 4];
            altered[0][at..at + 4].copy_from_slice(&u32::from(zero).to_le_bytes());
        }
        let refs: Vec<&[u8]> = altered.iter().map(|o| o.as_slice()).collect();
        let decision = fix(&refs);
        let bad: Vec<SumRelease> = ops
            .iter()
            .map(|(m, e)| {
                Master::import(&m.export())
                    .unwrap()
                    .release_sum(e, &policy, CTX, &refs, &decision)
                    .unwrap()
            })
            .collect();
        assert_eq!(policy.combine(CTX, &refs, &bad).unwrap(), want);
        lin.bench_function(
            format!("combine_with_errors/{n}x{ticks}/batch{batch}"),
            |b| b.iter(|| policy.combine(CTX, &refs, black_box(&bad)).unwrap()),
        );
    }
    lin.finish();
}

criterion_group! {
    name=schedule;
    config=Criterion::default().sample_size(10).warm_up_time(Duration::from_millis(300)).measurement_time(Duration::from_secs(1));
    targets=messages, epochs, extensions
}
criterion_main!(schedule);
