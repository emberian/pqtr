use criterion::{Criterion, SamplingMode, criterion_group, criterion_main};
use pqtr_sched::{Access, Master, Slot};
use std::{hint::black_box, time::Duration};

const SLOT: Slot = Slot {
    chain_id: 1,
    epoch: 0,
    round: 0,
    outcome: 0,
};
const MSG: [u8; 32] = [42; 32];
const CTX: &[u8] = b"auction";

fn benches(c: &mut Criterion) {
    let mut messages = c.benchmark_group("messages");
    messages.sampling_mode(SamplingMode::Flat);
    for n in [16, 32, 100, 128, 2000] {
        let t = n * 2 / 3 + 1;
        let mut members = Vec::new();
        let mut releases = Vec::new();
        for j in 0..n {
            let m = Master::generate().unwrap();
            let e = m.commit(j as u32, &[SLOT]).unwrap();
            members.push((e.commitment(), e.publish(SLOT).unwrap()));
            if j < t {
                releases.push(m.release(&e, SLOT).unwrap())
            }
        }
        let access = Access::new(SLOT, t, &members).unwrap();
        let ct = access.encrypt(CTX, &MSG).unwrap();
        assert_eq!(access.decrypt(CTX, &ct, &releases).unwrap(), MSG);
        assert!(access.decrypt(CTX, &ct, &releases[..t - 1]).is_err());
        println!("n={n} t={t} bytes={}", ct.len());
        messages.bench_function(format!("encrypt/{n}"), |b| {
            b.iter(|| access.encrypt(CTX, black_box(&MSG)).unwrap())
        });
        messages.bench_function(format!("decrypt/{n}"), |b| {
            b.iter(|| access.decrypt(CTX, black_box(&ct), &releases).unwrap())
        });
    }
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
        epoch.bench_function(format!("seeds/{n}"), |b| {
            b.iter(|| m.seed_tree(black_box(&slots)).unwrap())
        });
        epoch.bench_function(format!("both/{n}"), |b| {
            b.iter(|| m.commit(1, black_box(&slots)).unwrap())
        });
        let e = m.commit(1, &slots).unwrap();
        let r = m.release(&e, SLOT).unwrap();
        let root = e.commitment();
        assert_eq!(root.seed_root, m.seed_tree(&slots).unwrap().root());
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
