//! Single thread. Preload the directory, then time public API operations.
use srpw::{Mode, Setup};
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
    println!("K,N,t,mode,ct_overhead_B,release_B,pair_B,enc_ms,release_us,combine_ms,dec_ms");
    for k in [4, 5] {
        for n in [128usize, 512, 2048] {
            let t = (2 * n).div_ceil(3);
            let s = Setup::new([1; 32], n, k).unwrap();
            let (directory, secrets): (Vec<_>, Vec<_>) =
                (0..n).map(|i| s.register(42, i).unwrap()).unzip();
            let (releases, ms) = timed(|| {
                secrets
                    .into_iter()
                    .map(|sk| sk.release(&id))
                    .collect::<Vec<_>>()
            });
            let release_us = ms * 1000. / n as f64;
            for mode in [Mode::Ramp, Mode::Exact128] {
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
                    directory[0].len(),
                    median(enc),
                    median(combine),
                    median(dec)
                );
            }
        }
    }
}
