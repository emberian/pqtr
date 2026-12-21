//! Traffic and time of dealer-free key generation on the message-passing engine.
//!
//! Usage: `cargo run --release -p pqtr-mpc --example mpc_bench [-- --n N --keys K --trials T]`.
//! Without arguments it runs a small grid. Bytes count 12-bit field elements, 17-byte extension
//! elements and 32-byte hashes; signatures are reported as a count of signed messages.
use libcrux_ml_kem::mlkem768 as kem;
use pqtr_mpc::{FnAdversary, Honest, Params, Round};
use std::time::Instant;

fn run(n: usize, keys: usize, trials: usize) {
    let p = Params::new(n).unwrap();
    let mut per_key = Vec::new();
    let mut p2p = Vec::new();
    let mut chain = Vec::new();
    let mut max_party = Vec::new();
    let mut ms = Vec::new();
    let mut rel_ms = Vec::new();
    let mut signed = 0usize;
    let mut rounds = 0usize;
    for _ in 0..trials {
        let rhos: Vec<[u8; 32]> = (0..keys)
            .map(|_| {
                let mut r = [0u8; 32];
                getrandom::fill(&mut r).unwrap();
                r
            })
            .collect();
        let t0 = Instant::now();
        let out = p.generate_keys(&rhos, &mut Honest).unwrap();
        ms.push(t0.elapsed().as_secs_f64() * 1000.0 / keys as f64);
        let tr = &out.report.traffic;
        per_key.push(tr.mean_bytes_per_party_per_key());
        p2p.push(tr.mean_p2p_bytes_per_party_per_key());
        chain.push(tr.mean_chain_bytes_per_party_per_key());
        let worst = (0..n)
            .map(|i| tr.p2p_bytes.get(&i).copied().unwrap_or(0) + tr.chain_bytes.get(&i).copied().unwrap_or(0))
            .max()
            .unwrap() as f64
            / keys as f64;
        max_party.push(worst);
        signed = tr.signed_messages;
        rounds = tr.rounds;
        let k0 = &out.keys[0];
        let t1 = Instant::now();
        let dk = p.release(&k0.ek, &k0.shares).unwrap();
        rel_ms.push(t1.elapsed().as_secs_f64() * 1000.0);
        let pk = kem::MlKem768PublicKey::from(k0.ek);
        let (ct, ss) = kem::encapsulate(&pk, [7; 32]);
        assert_eq!(kem::decapsulate(&kem::MlKem768PrivateKey::from(*dk), &ct), ss);
    }
    let mean = |v: &[f64]| v.iter().sum::<f64>() / v.len() as f64;
    println!(
        "| {n} | {f} | {keys} | {trials} | {:.0} | {:.0} | {:.0} | {:.0} | {} | {} | {:.2} | {:.2} |",
        mean(&per_key),
        mean(&p2p),
        mean(&chain),
        mean(&max_party),
        signed,
        rounds,
        mean(&ms),
        mean(&rel_ms),
        f = p.f(),
    );
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let get = |flag: &str| args.iter().position(|a| a == flag).and_then(|i| args.get(i + 1)).and_then(|v| v.parse::<usize>().ok());
    println!("| n | f | keys | trials | B/party/key total | p2p | chain | max party B/key | signed msgs (batch) | rounds | gen ms/key | release ms |");
    println!("|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|");
    if args.iter().any(|a| a == "--cheat") {
        // One corrupt dealer sends one bad share: one dispute, then a clean re-run.
        let n = get("--n").unwrap_or(31);
        let p = Params::new(n).unwrap();
        let mut adv = FnAdversary {
            corrupt: [1usize].into_iter().collect(),
            act: |ctx: &pqtr_mpc::AdvCtx<'_>, _p: usize, mut out: pqtr_mpc::Outgoing| {
                if ctx.round == Round::Deal && ctx.plan.committees[0].members.contains(&1) {
                    if let Some((_, b)) = out.p2p.first_mut() {
                        b[0] = b[0] + pqtr_mpc::field::F(1);
                    }
                }
                out
            },
        };
        let t0 = Instant::now();
        let out = p.generate_keys(&[[3u8; 32]], &mut adv).unwrap();
        let tr = &out.report.traffic;
        println!(
            "cheat n={n}: attempts {}, excluded {:?}, mean B/party (total {:.0}, p2p {:.0}, chain {:.0}), {:.0} ms",
            out.report.attempts.len(),
            out.report.excluded,
            tr.mean_bytes_per_party_per_key(),
            tr.mean_p2p_bytes_per_party_per_key(),
            tr.mean_chain_bytes_per_party_per_key(),
            t0.elapsed().as_secs_f64() * 1000.0
        );
        return;
    }
    if let Some(n) = get("--n") {
        run(n, get("--keys").unwrap_or(1), get("--trials").unwrap_or(1));
        return;
    }
    for (n, keys, trials) in [(4, 1, 5), (7, 1, 5), (16, 1, 5), (16, 8, 3), (31, 1, 3), (64, 1, 2), (100, 1, 2), (100, 8, 1)] {
        run(n, keys, trials);
    }
}
