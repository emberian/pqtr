use libcrux_ml_kem::mlkem768 as kem;
use pqtr_mpc::{GenOptions, Params};
use std::time::Instant;

struct TrialMetrics {
    mean_b_per_key: f64,
    val_std_b_per_key: f64,
    min_b_per_key: f64,
    max_b_per_key: f64,
    ek_b_per_key: f64,
    rounds: usize,
    retries: usize,
    gen_ms_per_key: f64,
    rel_ms_per_key: f64,
}

fn mean_and_std(xs: &[f64]) -> (f64, f64) {
    let n = xs.len() as f64;
    let m = xs.iter().sum::<f64>() / n;
    if xs.len() <= 1 {
        return (m, 0.0);
    }
    let var = xs.iter().map(|&x| (x - m) * (x - m)).sum::<f64>() / (n - 1.0);
    (m, var.sqrt())
}

fn run_case(n: usize, w: usize, batch_keys: usize, trials: usize, with_z_tag: bool) {
    let p = Params::new(n, w).unwrap();
    let opts = GenOptions {
        with_z_tag,
        disseminate_full_ek: true,
        ..GenOptions::default()
    };

    let mut history = Vec::with_capacity(trials);
    let mut last_counts = None;

    for _ in 0..trials {
        let mut rhos = vec![[0u8; 32]; batch_keys];
        for r in &mut rhos {
            getrandom::fill(r).unwrap();
        }
        let start = Instant::now();
        let batch = p.generate_batch_active(&rhos, &opts).unwrap();
        let gen_ms_total = start.elapsed().as_secs_f64() * 1000.0;

        // Measure release + stock libcrux validation/encaps/decaps on key 0:
        let gk = &batch.keys[0];
        let start_rel = Instant::now();
        let rep = p
            .release_attributed(&gk.ek, gk.z_tag.as_ref(), &gk.shares)
            .unwrap();
        let rel_ms = start_rel.elapsed().as_secs_f64() * 1000.0;
        assert!(rep.bad_validators.is_empty());

        let pk = kem::MlKem768PublicKey::from(gk.ek);
        let sk = kem::MlKem768PrivateKey::from(*rep.dk);
        assert!(kem::validate_public_key(&pk));
        let mut coins = [0u8; 32];
        getrandom::fill(&mut coins).unwrap();
        let (ct, ss) = kem::encapsulate(&pk, coins);
        assert!(kem::validate_private_key(&sk, &ct));
        assert_eq!(kem::decapsulate(&sk, &ct), ss);

        let t = batch.traffic;
        let k_f = batch_keys as f64;
        let per_val_b: Vec<f64> = t.sent.iter().map(|&b| b as f64 / k_f).collect();
        let (mean_b, val_std_b) = mean_and_std(&per_val_b);
        let min_b = per_val_b.iter().copied().fold(f64::INFINITY, f64::min);
        let max_b = per_val_b.iter().copied().fold(0.0, f64::max);
        let ek_b = (t.sent_ek_dissemination.iter().sum::<usize>() as f64) / (n as f64 * k_f);

        last_counts = Some(t.elements);
        history.push(TrialMetrics {
            mean_b_per_key: mean_b,
            val_std_b_per_key: val_std_b,
            min_b_per_key: min_b,
            max_b_per_key: max_b,
            ek_b_per_key: ek_b,
            rounds: t.rounds,
            retries: t.retries,
            gen_ms_per_key: gen_ms_total / k_f,
            rel_ms_per_key: rel_ms,
        });
    }

    let means_b: Vec<f64> = history.iter().map(|h| h.mean_b_per_key).collect();
    let gen_ms: Vec<f64> = history.iter().map(|h| h.gen_ms_per_key).collect();
    let rel_ms: Vec<f64> = history.iter().map(|h| h.rel_ms_per_key).collect();
    let rounds_f: Vec<f64> = history.iter().map(|h| h.rounds as f64).collect();
    let retries_f: Vec<f64> = history.iter().map(|h| h.retries as f64 / batch_keys as f64).collect();

    let (b_mean, b_trial_std) = mean_and_std(&means_b);
    let (g_mean, g_std) = mean_and_std(&gen_ms);
    let (r_mean, r_std) = mean_and_std(&rel_ms);
    let (rd_mean, rd_std) = mean_and_std(&rounds_f);
    let (ret_mean, _) = mean_and_std(&retries_f);

    let val_std_avg =
        history.iter().map(|h| h.val_std_b_per_key).sum::<f64>() / history.len() as f64;
    let min_b_all = history
        .iter()
        .map(|h| h.min_b_per_key)
        .fold(f64::INFINITY, f64::min);
    let max_b_all = history
        .iter()
        .map(|h| h.max_b_per_key)
        .fold(0.0, f64::max);
    let ek_b = history[0].ek_b_per_key;

    println!(
        "n={n} w={w} batch={batch_keys} ztag={with_z_tag} trials={trials} | k={} silent={} rel_B={} | mpc_B/val/key={b_mean:.1} (trial_sd={b_trial_std:.1}, role_sd={val_std_avg:.1}, min={min_b_all:.1}, max={max_b_all:.1}) +ek_B/val/key={:.1} | rounds={rd_mean:.2} (sd={rd_std:.2}) retries/key={ret_mean:.2} | gen_ms/key={g_mean:.3} (sd={g_std:.3}) rel_ms={r_mean:.3} (sd={r_std:.3}) | {:?}",
        p.threshold(),
        p.silent_bound(),
        p.release_bytes(),
        b_mean + ek_b,
        last_counts.unwrap()
    );
}

fn main() {
    let large = std::env::args().any(|a| a == "--large");
    if !large {
        // n = 16 (10 trials each): unpacked, single-key packed, 1-chunk pool (3), 8-chunk pool (24), + ZTag pool
        for (batch_k, w, ztag) in [
            (1, 1, false),
            (1, 3, false),
            (3, 3, false),
            (24, 3, false),
            (24, 3, true),
        ] {
            run_case(16, w, batch_k, 10, ztag);
        }
        // n = 100 (10 trials each): unpacked, single-key packed, 1-chunk pool (12), 8-chunk pool (96), + ZTag pool
        for (batch_k, w, ztag) in [
            (1, 1, false),
            (1, 12, false),
            (12, 12, false),
            (96, 12, false),
            (96, 12, true),
        ] {
            run_case(100, w, batch_k, 10, ztag);
        }
    } else {
        // Explicit single large run at n = 2000 (1 trial each: unpacked w=1 and packed pool w=223, batch=223)
        run_case(2000, 1, 1, 1, false);
        run_case(2000, 223, 223, 1, false);
    }
}
