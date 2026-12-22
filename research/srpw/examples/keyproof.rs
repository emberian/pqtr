//! The registration proof at the reference epoch: bytes, and prover and
//! verifier time on one thread. `keyproof [slots]`, 256 by default.
use srpw::{Epoch, Setup};
use std::time::Instant;

fn median(mut v: Vec<f64>) -> f64 {
    v.sort_by(f64::total_cmp);
    v[v.len() / 2]
}

fn main() {
    let slots = std::env::args().nth(1).map_or(256, |x| x.parse().unwrap());
    let epoch = Epoch {
        number: 1,
        first_slot: 1000,
        slots,
    };
    println!("K,N,slots,pair_B,pairs_B,proof_B,proof_B_per_slot,register_ms,keygen_ms,admit_ms");
    // Rank 5 is the specified set; rank 4 is printed for comparison.
    for k in [5, 4] {
        for n in [128usize, 512, 2048] {
            let s = if k == 5 {
                Setup::new([1; 32], n)
            } else {
                Setup::comparison_rank_4([1; 32], n)
            }
            .unwrap();
            let (mut register, mut admit) = (vec![], vec![]);
            let mut sizes = (0, 0, 0);
            for run in 0..5 {
                let start = Instant::now();
                let (posted, _) = s.register(&epoch, run).unwrap();
                register.push(start.elapsed().as_secs_f64() * 1e3);
                let start = Instant::now();
                s.admit(&epoch, run, &posted).unwrap();
                admit.push(start.elapsed().as_secs_f64() * 1e3);
                let pairs: usize = posted.pairs.iter().map(Vec::len).sum();
                sizes = (posted.pairs[0].len(), pairs, posted.proof.len());
            }
            let start = Instant::now();
            let keys = s.keygen_only(&epoch, 0);
            let keygen = start.elapsed().as_secs_f64() * 1e3;
            assert_eq!(keys, sizes.1);
            println!(
                "{k},{n},{slots},{},{},{},{:.1},{:.0},{keygen:.0},{:.0}",
                sizes.0,
                sizes.1,
                sizes.2,
                sizes.2 as f64 / slots as f64,
                median(register),
                median(admit)
            );
        }
    }
}
