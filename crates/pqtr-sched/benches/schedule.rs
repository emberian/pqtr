use criterion::{Criterion, SamplingMode, criterion_group, criterion_main};
use pqtr_sched::{Access, Commitment, Formula, Master, PublishedKey, Release, Roster, Slot};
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
        let e = m.commit(j as u32, &[slot]).unwrap();
        members.push((e.commitment(), e.publish(slot).unwrap()));
        if j < released {
            releases.push(m.release(&e, slot).unwrap())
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

fn benches(c: &mut Criterion) {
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

    let mut epoch = c.benchmark_group("epoch");
    epoch.sampling_mode(SamplingMode::Flat);
    let m = Master::generate().unwrap();
    for n in [10_000, 100_000] {
        let slots: Vec<_> = (0..n)
            .map(|i| Slot {
                round: i / 2,
                outcome: (i % 2) as u32,
                ..SLOT
            })
            .collect();
        epoch.bench_function(format!("commit/{n}"), |b| {
            b.iter(|| m.commit(1, black_box(&slots)).unwrap())
        });
        let e = m.commit(1, &slots).unwrap();
        let r = m.release(&e, SLOT).unwrap();
        let root = e.commitment();
        println!(
            "slots={n} depth={} release_bytes={}",
            r.path.siblings.len(),
            r.encode().unwrap().len()
        );
        epoch.bench_function(format!("verify/{n}"), |b| {
            b.iter(|| black_box(&r).verify(black_box(&root), SLOT).unwrap())
        });
    }
    epoch.finish();
}

criterion_group! {
    name=schedule;
    config=Criterion::default().sample_size(10).warm_up_time(Duration::from_millis(300)).measurement_time(Duration::from_secs(1));
    targets=benches
}
criterion_main!(schedule);
