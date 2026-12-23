//! Single thread. Preload the directory, then time public API operations.
use srpw::{Epoch, Mode, Setup};
use std::{hint::black_box, time::Instant};

fn timed<T>(f: impl FnOnce() -> T) -> (T, f64) {
    let start = Instant::now();
    let v = black_box(f());
    (v, start.elapsed().as_secs_f64() * 1000.)
}

fn median(mut vals: Vec<f64>) -> f64 {
    vals.sort_by(f64::total_cmp);
    vals[vals.len() / 2]
}

fn main() {
    let id = [17; 32];
    let payload = [0x42; 256];
    // `measure [N...]`, the three reference sizes by default.
    let mut sizes: Vec<usize> = std::env::args()
        .skip(1)
        .map(|x| x.parse().unwrap())
        .collect();
    if sizes.is_empty() {
        sizes = vec![128, 512, 2048];
    }
    println!("K,N,t,mode,ct_overhead_B,release_B,pair_B,enc_ms,release_us,combine_ms,dec_ms");
    // Rank 5 is the specified set; rank 4 is printed for comparison.
    for k in [5, 4] {
        for &n in &sizes {
            let t = (2 * n).div_ceil(3);
            let s = if k == 5 {
                Setup::new([1; 32], n)
            } else {
                Setup::comparison_rank_4([1; 32], n)
            }
            .unwrap();
            // One slot per member here: the proof's cost is measured at
            // the reference epoch in the keyproof example.
            let epoch = Epoch {
                number: 0,
                first_slot: 42,
                slots: 1,
            };
            let workers = std::thread::available_parallelism().map_or(1, |p| p.get());
            let mut posted: Vec<_> = (0..n).map(|_| None).collect();
            std::thread::scope(|scope| {
                for (w, chunk) in posted.chunks_mut(n.div_ceil(workers)).enumerate() {
                    let (s, epoch) = (&s, &epoch);
                    scope.spawn(move || {
                        for (j, slot) in chunk.iter_mut().enumerate() {
                            let i = w * n.div_ceil(workers) + j;
                            let (reg, mut secrets) = s.register(epoch, i).unwrap();
                            let pair = reg.pairs[0].len();
                            *slot =
                                Some((s.admit(epoch, i, &reg).unwrap(), secrets.remove(0), pair));
                        }
                    });
                }
            });
            let mut pair_len = 0;
            let (directory, secrets): (Vec<_>, Vec<_>) = posted
                .into_iter()
                .map(|x| {
                    let (admitted, secret, pair) = x.unwrap();
                    pair_len = pair;
                    (admitted, secret)
                })
                .unzip();
            let (releases, ms) = timed(|| {
                secrets
                    .into_iter()
                    .map(|sk| sk.release(&id))
                    .collect::<Vec<_>>()
            });
            let release_us = ms * 1000. / n as f64;
            for mode in [Mode::Ramp, Mode::RomCompact, Mode::Exact128, Mode::Rom48] {
                let c = s.committee(42, &directory, t, mode).unwrap();
                let mut enc = vec![];
                let mut combine = vec![];
                let mut dec = vec![];
                let mut overhead = 0;
                for iteration in 0..8 {
                    let (ct, e) = timed(|| c.encrypt(&id, &payload).unwrap());
                    let (key, b) = timed(|| c.combine(&id, &releases[..t]).unwrap());
                    let (plain, d) = timed(|| key.decrypt(&ct).unwrap());
                    assert_eq!(plain, payload);
                    overhead = ct.len() - payload.len();
                    if iteration != 0 {
                        enc.push(e);
                        combine.push(b);
                        dec.push(d);
                    }
                }
                println!(
                    "{k},{n},{t},{mode:?},{overhead},{},{},{:.3},{release_us:.3},{:.3},{:.3}",
                    releases[0].bytes.len(),
                    pair_len,
                    median(enc),
                    median(combine),
                    median(dec)
                );
            }
        }
    }
}
