use libcrux_ml_kem::mlkem768 as kem;
use pqtr_mpc::Params;
use std::time::Instant;
fn main() {
    let large = std::env::args().any(|a| a == "--large");
    for (n, packed) in [(16, 3), (100, 12), (2000, 223)] {
        if (n == 2000) != large {
            continue;
        }
        for w in [1, packed] {
            let p = Params::new(n, w).unwrap();
            let mut rho = [0; 32];
            getrandom::fill(&mut rho).unwrap();
            let start = Instant::now();
            let key = p.generate(rho);
            let gen_ms = start.elapsed().as_secs_f64() * 1000.;
            let start = Instant::now();
            let dk = p.release(&key.ek, &key.shares).unwrap();
            let release_ms = start.elapsed().as_secs_f64() * 1000.;
            let pk = kem::MlKem768PublicKey::from(key.ek);
            let sk = kem::MlKem768PrivateKey::from(*dk);
            assert!(kem::validate_public_key(&pk));
            let mut coins = [0; 32];
            getrandom::fill(&mut coins).unwrap();
            let (ct, ss) = kem::encapsulate(&pk, coins);
            assert!(kem::validate_private_key(&sk, &ct));
            assert_eq!(kem::decapsulate(&sk, &ct), ss);
            let t = key.traffic;
            let total = t.sent.iter().sum::<usize>();
            println!(
                "n={n} width={w} k={} silent={} rounds={} retries={} generation_ms={gen_ms:.3} release_ms={release_ms:.3} release_bytes={} total={total} mean={:.3} min={} max={} {:?}",
                p.threshold(),
                p.silent_bound(),
                t.rounds,
                t.retries,
                p.release_bytes(),
                total as f64 / n as f64,
                t.sent.iter().min().unwrap(),
                t.sent.iter().max().unwrap(),
                t.elements
            );
        }
    }
}
