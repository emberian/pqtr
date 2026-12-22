//! Traffic and time of dealer-free key generation on the message-passing engine.
//!
//! Usage: `cargo run --release -p pqtr-mpc --example mpc_bench [-- --n N --keys K --trials T]`,
//! with `--packed` for the packed protocol at its default widths, or `--ell L --stored S` for
//! given widths, and `--plain` / `--seeded` to fix how shares are dealt. Without arguments it runs
//! a small grid of both protocols.
//!
//! Every byte that a party sends is counted: 12-bit field elements, 20-byte extension elements,
//! 32-byte hashes, the Merkle path of every point-to-point message, and the signed round roots
//! (36 bytes and an ML-DSA-65 signature of 3,309 bytes per party and point-to-point round).
use libcrux_ml_kem::mlkem768 as kem;
use pqtr_mpc::{FnAdversary, Honest, Params, Round, Share};
use std::time::Instant;

fn rhos(keys: usize) -> Vec<[u8; 32]> {
    (0..keys)
        .map(|_| {
            let mut r = [0u8; 32];
            getrandom::fill(&mut r).unwrap();
            r
        })
        .collect()
}

/// One table row: means over `trials` runs.
fn run(p: Params, keys: usize, trials: usize) {
    let n = p.n();
    let (mut per_key, mut p2p, mut chain, mut max_party, mut ms, mut rel_ms) = (Vec::new(), Vec::new(), Vec::new(), Vec::new(), Vec::new(), Vec::new());
    let (mut signed, mut rounds, mut chain_all, mut paths) = (0usize, 0usize, 0.0, 0.0);
    for _ in 0..trials {
        let t0 = Instant::now();
        let out = p.generate_keys(&rhos(keys), &mut Honest).unwrap();
        ms.push(t0.elapsed().as_secs_f64() * 1000.0 / keys as f64);
        let tr = &out.report.traffic;
        per_key.push(tr.mean_bytes_per_party_per_key());
        p2p.push(tr.mean_p2p_bytes_per_party_per_key());
        chain.push(tr.mean_chain_bytes_per_party_per_key());
        max_party.push((0..n).map(|i| tr.p2p_bytes.get(&i).copied().unwrap_or(0) + tr.chain_bytes.get(&i).copied().unwrap_or(0)).max().unwrap() as f64 / keys as f64);
        signed = tr.signatures;
        rounds = tr.rounds;
        chain_all = tr.chain_total_per_key();
        paths = tr.by_round.values().map(|r| r.paths).sum::<usize>() as f64 / n as f64 / keys as f64;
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
        "| {n} | {f} | {ell} | {ells} | {keys} | {trials} | {:.0} | {:.0} | {:.0} | {:.0} | {:.0} | {:.0} | {} | {} | {} | {:.2} | {:.2} |",
        mean(&per_key),
        mean(&p2p),
        paths,
        mean(&chain),
        chain_all,
        mean(&max_party),
        p.release_bytes(),
        signed,
        rounds,
        mean(&ms),
        mean(&rel_ms),
        f = p.f(),
        ell = p.width(),
        ells = p.stored_width(),
    );
}

const HEADER: &str = "| n | f | keys per chunk | stored width | keys | trials | sent B/validator/key | of which p2p | of which Merkle paths | of which own chain posts | chain B/key (all posts) | max validator B/key | vote B | signatures (session) | rounds | gen ms/key (all n simulated) | release ms |\n|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|";

/// One packed run in detail: where the bytes go.
fn detail(p: Params, keys: usize) {
    let n = p.n();
    let layout = p.packed_layout(keys).expect("packed parameters");
    println!(
        "packed: n = {n}, f = {}, ell = {}, stored width = {}, keys = {keys} ({} chunks of {}), degrees D = {}, Dc = {}, Ds = {} (2f = {}), {} rows, {} collectors, {} storage kings, compression levels {:?} (groups x size), seeded dealing: {}",
        p.f(),
        p.width(),
        p.stored_width(),
        layout.chunks,
        layout.ell,
        layout.d,
        layout.dc,
        layout.ds,
        2 * p.f(),
        layout.rows,
        layout.collectors.len(),
        layout.tkings.len(),
        layout.levels.iter().map(|l| (l.total, l.size)).collect::<Vec<_>>(),
        layout.prf,
    );
    let t0 = Instant::now();
    let out = p.generate_keys(&rhos(keys), &mut Honest).unwrap();
    let secs = t0.elapsed().as_secs_f64();
    assert_eq!(out.report.attempts.len(), 1);
    let tr = &out.report.traffic;
    let per = |bytes: usize| bytes as f64 / n as f64 / keys as f64;
    println!("generation: {secs:.1} s for all {n} validators in one process ({:.1} ms per key), {} rounds, {} signatures, {} chain posts", secs * 1000.0 / keys as f64, tr.rounds, tr.signatures, tr.chain_posts);
    println!("\n| round | messages | bodies B/validator/key | Merkle paths | signed roots | other chain posts |\n|---|---:|---:|---:|---:|---:|");
    let (mut payload, mut paths, mut roots, mut posts, mut messages) = (0, 0, 0, 0, 0);
    for (round, r) in &tr.by_round {
        println!("| {round:?} | {} | {:.1} | {:.1} | {:.1} | {:.1} |", r.messages, per(r.payload), per(r.paths), per(r.roots), per(r.posts));
        payload += r.payload;
        paths += r.paths;
        roots += r.roots;
        posts += r.posts;
        messages += r.messages;
    }
    println!("| all | {messages} | {:.1} | {:.1} | {:.1} | {:.1} |", per(payload), per(paths), per(roots), per(posts));
    println!("\nsent per validator per key: {:.1} B = bodies {:.1} + paths {:.1} + signed roots {:.1} + other posts {:.1}", per(payload + paths + roots + posts), per(payload), per(paths), per(roots), per(posts));
    println!("chain per key (what every validator downloads): {:.1} B = signed roots {:.1} + other posts {:.1} (of which the public key itself: 1152)", (roots + posts) as f64 / keys as f64, roots as f64 / keys as f64, posts as f64 / keys as f64);
    let worst = (0..n).map(|i| tr.p2p_bytes.get(&i).copied().unwrap_or(0) + tr.chain_bytes.get(&i).copied().unwrap_or(0)).max().unwrap();
    println!("largest sender: {:.1} B per key", worst as f64 / keys as f64);
    println!("\ndeal round bodies by purpose (from the message layout; B/validator/key):");
    let deal_total: usize = layout.deal_breakdown().iter().map(|(_, e)| e).sum();
    for (name, elements) in layout.deal_breakdown() {
        println!("  {name}: {:.1}", per((12 * elements).div_ceil(8)));
    }
    println!("  (sum {:.1}; measured deal bodies {:.1})", per((12 * deal_total).div_ceil(8)), per(tr.by_round[&Round::Deal].payload));

    // Release: all votes right; then f wrong votes (beyond unique decoding for packed shares).
    let k0 = &out.keys[0];
    let t1 = Instant::now();
    let dk = p.release(&k0.ek, &k0.shares).unwrap();
    let all_ms = t1.elapsed().as_secs_f64() * 1000.0;
    let mut votes: Vec<Share> = k0.shares.clone();
    for v in votes.iter_mut().take(p.f()) {
        let wrong: Vec<_> = v.fields().iter().map(|&x| x + pqtr_mpc::field::F(1)).collect();
        *v = Share::from_raw(v.index(), wrong);
    }
    let t2 = Instant::now();
    let rep = p.release_attributed(&k0.ek, &votes).unwrap();
    let wrong_ms = t2.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(&rep.dk[..], &dk[..]);
    assert_eq!(rep.bad_validators.len(), p.f());
    println!("\nrelease: vote {} B; all votes right {all_ms:.1} ms; {} wrong votes of {n} {wrong_ms:.1} ms (all {} listed)", p.release_bytes(), p.f(), p.f());
    let pk = kem::MlKem768PublicKey::from(k0.ek);
    let (ct, ss) = kem::encapsulate(&pk, [7; 32]);
    assert_eq!(kem::decapsulate(&kem::MlKem768PrivateKey::from(*dk), &ct), ss);
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let get = |flag: &str| args.iter().position(|a| a == flag).and_then(|i| args.get(i + 1)).and_then(|v| v.parse::<usize>().ok());
    let has = |flag: &str| args.iter().any(|a| a == flag);
    let params = |n: usize| -> Params {
        let p = match (get("--ell"), has("--packed")) {
            (Some(ell), _) => Params::with_widths(n, ell, get("--stored").unwrap_or(1)).expect("admissible widths"),
            (None, true) => Params::packed(n).unwrap(),
            _ => Params::new(n).unwrap(),
        };
        if has("--plain") {
            p.with_seeded_dealing(false)
        } else if has("--seeded") {
            p.with_seeded_dealing(true)
        } else {
            p
        }
    };
    if has("--cheat") {
        // One corrupt dealer sends one bad share: one dispute, then a clean re-run.
        let n = get("--n").unwrap_or(31);
        let p = params(n);
        let mut adv = FnAdversary {
            corrupt: [1usize].into_iter().collect(),
            act: |ctx: &pqtr_mpc::AdvCtx<'_>, _p: usize, mut out: pqtr_mpc::Outgoing| {
                if ctx.round == Round::Deal && ctx.plan.committees[0].members.contains(&1) {
                    if let Some((_, b)) = out.p2p.iter_mut().find(|(to, _)| *to != 1) {
                        let last = b.len() - 1;
                        b[last] = b[last] + pqtr_mpc::field::F(1);
                    }
                }
                out
            },
        };
        let keys = get("--keys").unwrap_or(1);
        let t0 = Instant::now();
        let out = p.generate_keys(&rhos(keys), &mut adv).unwrap();
        let tr = &out.report.traffic;
        println!(
            "cheat n={n} ell={} keys={keys}: attempts {}, first abort {:?}, excluded {:?}, mean B/validator/key (total {:.0}, p2p {:.0}, chain {:.0}), {:.0} ms",
            p.width(),
            out.report.attempts.len(),
            out.report.attempts[0].reason,
            out.report.excluded,
            tr.mean_bytes_per_party_per_key(),
            tr.mean_p2p_bytes_per_party_per_key(),
            tr.mean_chain_bytes_per_party_per_key(),
            t0.elapsed().as_secs_f64() * 1000.0
        );
        return;
    }
    if let Some(n) = get("--n") {
        let p = params(n);
        let keys = get("--keys").unwrap_or(p.width());
        if has("--detail") && p.width() > 1 {
            detail(p, keys);
        } else {
            println!("{HEADER}");
            run(p, keys, get("--trials").unwrap_or(1));
        }
        return;
    }
    println!("{HEADER}");
    for (n, keys, trials) in [(4, 1, 3), (7, 1, 3), (16, 1, 3), (16, 8, 2), (31, 1, 2), (64, 1, 1), (100, 1, 1), (100, 8, 1)] {
        run(Params::new(n).unwrap(), keys, trials);
    }
    for (n, keys, trials) in [(16, 2, 3), (16, 16, 2), (31, 4, 2), (31, 32, 1), (64, 8, 1), (100, 12, 1), (100, 96, 1)] {
        run(Params::packed(n).unwrap(), keys, trials);
    }
}
