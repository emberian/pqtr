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
//! Chain posts other than roots are charged their body: the chain is taken to authenticate their
//! author. `--detail` also prints what they would cost with a signature of their own.
//!
//! What a clean session leaves out is measured by three more modes, each with one corrupt party:
//! `--cheat` (a wrong dealt share: an aborted session with its dispute, then a clean one),
//! `--withhold` (a withheld message: a complaint and its answer on the chain, no abort) and
//! `--fallback` (a withheld coin of the claim check: the openings go on the chain). `--release`
//! times the release of a packed key shared by a trusted dealer, with silent and wrong votes.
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
        paths = tr.by_round.values().map(|r| r.paths + r.salts).sum::<usize>() as f64 / n as f64 / keys as f64;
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

const HEADER: &str = "| n | f | keys per chunk | stored width | keys | trials | sent B/validator/key | of which p2p | of which Merkle paths and leaf salts | of which own chain posts | chain B/key (all posts) | max validator B/key | vote B | signatures (session) | rounds | gen ms/key (all n simulated) | release ms |\n|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|";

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
    println!("\n| round | messages | bodies B/validator/key | Merkle paths | leaf salts | signed roots | other chain posts |\n|---|---:|---:|---:|---:|---:|---:|");
    let (mut payload, mut paths, mut salts, mut roots, mut posts, mut messages) = (0, 0, 0, 0, 0, 0);
    for (round, r) in &tr.by_round {
        println!("| {round:?} | {} | {:.1} | {:.1} | {:.1} | {:.1} | {:.1} |", r.messages, per(r.payload), per(r.paths), per(r.salts), per(r.roots), per(r.posts));
        payload += r.payload;
        paths += r.paths;
        salts += r.salts;
        roots += r.roots;
        posts += r.posts;
        messages += r.messages;
    }
    println!("| all | {messages} | {:.1} | {:.1} | {:.1} | {:.1} | {:.1} |", per(payload), per(paths), per(salts), per(roots), per(posts));
    println!("\nsent per validator per key: {:.1} B = bodies {:.1} + paths {:.1} + leaf salts {:.1} + signed roots {:.1} + other posts {:.1}", per(payload + paths + salts + roots + posts), per(payload), per(paths), per(salts), per(roots), per(posts));
    println!("chain per key (what every validator downloads): {:.1} B = signed roots {:.1} + other posts {:.1} (of which the public key itself: 1152)", (roots + posts) as f64 / keys as f64, roots as f64 / keys as f64, posts as f64 / keys as f64);
    let worst = (0..n).map(|i| tr.p2p_bytes.get(&i).copied().unwrap_or(0) + tr.chain_bytes.get(&i).copied().unwrap_or(0)).max().unwrap();
    println!("largest sender: {:.1} B per key ({:.1} times the mean)", worst as f64 / keys as f64, worst as f64 * n as f64 / (payload + paths + salts + roots + posts) as f64);
    let unsigned = tr.chain_posts - tr.signatures;
    println!(
        "chain posts: {} signed roots and {unsigned} others, charged their body only. With an ML-DSA-65 signature of its own on each of those: {:.1} B more sent per validator per key, {:.1} B more on the chain per key",
        tr.signatures,
        per(unsigned * 3309),
        (unsigned * 3309) as f64 / keys as f64
    );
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

/// One session with one corrupt party (validator 1) that deviates by `act`, then what it cost.
fn deviation(p: Params, keys: usize, what: &str, act: impl FnMut(&pqtr_mpc::AdvCtx<'_>, usize, pqtr_mpc::Outgoing) -> pqtr_mpc::Outgoing) {
    let n = p.n();
    let mut adv = FnAdversary { corrupt: [1usize].into_iter().collect(), act };
    let t0 = Instant::now();
    let out = p.generate_keys(&rhos(keys), &mut adv).unwrap();
    let (tr, r) = (&out.report.traffic, &out.report);
    let chain: usize = tr.chain_bytes.values().sum();
    let round_posts = |pick: &dyn Fn(&Round) -> bool| tr.by_round.iter().filter(|(round, _)| pick(round)).map(|(_, t)| t.posts).sum::<usize>();
    println!(
        "{what}, n = {n}, ell = {}, keys = {keys}: attempts {}, first abort {:?}, excluded {:?}, slashed {:?}, absent {:?}, pairs {}",
        p.width(),
        r.attempts.len(),
        r.attempts[0].reason,
        r.excluded,
        r.slashed,
        r.absent,
        r.pairs.len()
    );
    println!(
        "  sent per validator per key {:.0} B (point to point {:.0}, chain {:.0}); chain in all {:.2} MB = {:.1} kB per key; {} rounds; {:.0} ms",
        tr.mean_bytes_per_party_per_key(),
        tr.mean_p2p_bytes_per_party_per_key(),
        tr.mean_chain_bytes_per_party_per_key(),
        chain as f64 / 1e6,
        chain as f64 / 1e3 / keys as f64,
        tr.rounds,
        t0.elapsed().as_secs_f64() * 1000.0
    );
    println!(
        "  of the chain: dispute reveals {:.2} MB, complaints {} B, answers {} B, openings of the fallback {:.1} kB ({:.1} kB per key)",
        round_posts(&|r| *r == Round::Dispute) as f64 / 1e6,
        round_posts(&|r| matches!(r, Round::Complain(_))),
        round_posts(&|r| matches!(r, Round::Answer(_))),
        round_posts(&|r| *r == Round::ChainOpen) as f64 / 1e3,
        round_posts(&|r| *r == Round::ChainOpen) as f64 / 1e3 / keys as f64
    );
}

/// Release of one packed key at `n`, shared by a trusted dealer: times with silent and wrong votes.
fn release(p: Params) {
    use pqtr_mpc::{field::F, gs::gs_params, sharing};
    let (n, f, w, d) = (p.n(), p.f(), p.stored_width(), p.degree());
    let mut seed = [0u8; 64];
    getrandom::fill(&mut seed).unwrap();
    let kp = kem::generate_key_pair(seed);
    let ek: [u8; 1184] = *kp.pk();
    let mut s_hat = vec![F(0); 768];
    assert!(pqtr_mpc::ring::decode_canonical(&kp.sk()[..1152], &mut s_hat));
    let mut def = sharing::slot_points(w);
    def.extend_from_slice(&sharing::parties(n)[..f]);
    let m = sharing::interpolate(&def, &sharing::parties(n));
    let mut data = vec![Vec::with_capacity(p.blocks()); n];
    for b in 0..p.blocks() {
        let mut vals = s_hat[b * w..(b + 1) * w].to_vec();
        vals.extend_from_slice(&sharing::random(f));
        for (j, row) in m.chunks_exact(def.len()).enumerate() {
            data[j].push(sharing::dot(row, &vals));
        }
    }
    // The rows of the randomness behind z: degree f, secret at 0.
    for _ in 0..pqtr_mpc::release::Z_ELEMS {
        let row = sharing::shamir_shares(sharing::random(1)[0], &sharing::random(f), &sharing::parties(n));
        data.iter_mut().zip(row).for_each(|(d, v)| d.push(v));
    }
    let shares: Vec<Share> = data.into_iter().enumerate().map(|(j, d)| Share::from_raw(j, d)).collect();
    let dk = p.release(&ek, &shares).unwrap();
    println!("release, n = {n}, f = {f}, stored width {w}, degree {d}, vote {} B\n", p.release_bytes());
    println!("| silent | wrong | votes | right votes | multiplicity | ms | outcome |\n|---:|---:|---:|---:|---:|---:|---|");
    // Votes: `missing` honest validators and `silent` corrupt ones do not vote, `wrong` corrupt ones vote wrong.
    let run = |silent: usize, wrong: usize, missing: usize| {
        let votes: Vec<Share> = shares
            .iter()
            .filter(|s| s.index() >= silent && s.index() < n - missing)
            .map(|s| if s.index() < silent + wrong { Share::from_raw(s.index(), s.fields().iter().map(|&x| x + F(1 + s.index() as u16 % 7)).collect()) } else { s.clone() })
            .collect();
        let (m, right) = (votes.len(), votes.len() - wrong);
        let unique = 2 * wrong + d + 1 <= m;
        let mult = (1..=24).find(|&s| gs_params(m, d, right, s).is_some());
        // The work of a decoding grows with the fourth power of the multiplicity; at a large n the
        // rows near the decoder's limit would run for hours.
        // (Below the release quorum nothing is decoded at a high multiplicity: the release refuses.)
        if !unique && n > 500 && mult.is_none_or(|s| s > 5) && right >= p.release_quorum() {
            println!("| {silent} | {wrong} | {m} | {right} | {} | not run | |", mult.map_or("above 24".into(), |s| s.to_string()));
            return;
        }
        let t0 = Instant::now();
        let res = p.release_attributed(&ek, &votes);
        let ms = t0.elapsed().as_secs_f64() * 1000.0;
        let outcome = match &res {
            Ok(rep) if rep.dk[..] == dk[..] => format!("released, {} named", rep.bad_validators.len()),
            Ok(_) => "WRONG KEY".into(),
            Err(e) => format!("{e:?}"),
        };
        let how = if unique { "unique".to_string() } else { mult.map_or("above 24".into(), |s| s.to_string()) };
        println!("| {silent} | {wrong} | {m} | {right} | {how} | {ms:.1} | {outcome} |");
    };
    run(0, 0, 0);
    for silent in [0, f / 6, f / 3, f / 2, 2 * f / 3, f] {
        run(silent, f - silent, 0);
    }
    // Honest votes missing as well, with all f corrupt votes wrong: up to the last number of votes
    // that is decodable at all, and one below it. A release needs 2f + 1 right votes, so these
    // rows are refused whenever fewer are left (always at n = 3f + 1), whatever the decoder could do.
    let fewest = (d + 1..=n).find(|&m| 2 * f + d + 1 <= m || gs_params(m, d, m - f, 24).is_some()).unwrap();
    for missing in [(n - fewest) / 4, (n - fewest) / 2, n - fewest, n - fewest + 1] {
        run(0, f, missing);
    }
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
    if has("--release") {
        release(Params::packed(get("--n").unwrap_or(100)).unwrap());
        return;
    }
    if has("--cheat") || has("--withhold") || has("--fallback") {
        let n = get("--n").unwrap_or(31);
        let p = params(n);
        let keys = get("--keys").unwrap_or(1);
        if has("--cheat") {
            // One corrupt dealer sends one bad share: one dispute, then a clean re-run.
            deviation(p, keys, "a wrong dealt share", |ctx, _p, mut out| {
                if ctx.round == Round::Deal && ctx.plan.committees[0].members.contains(&1) {
                    if let Some((_, b)) = out.p2p.iter_mut().find(|(to, _)| *to != 1) {
                        let last = b.len() - 1;
                        b[last] = b[last] + pqtr_mpc::field::F(1);
                    }
                }
                out
            });
        }
        if has("--withhold") {
            // One corrupt dealer withholds its deal to one validator, which complains; it answers.
            deviation(p, keys, "a withheld deal, answered on the chain", |ctx, _p, mut out| {
                if ctx.round == Round::Deal {
                    let at = out.p2p.iter().position(|(to, _)| *to != 1).unwrap();
                    let m = out.p2p.remove(at);
                    out.withheld.push(m);
                }
                out
            });
            // The most one corrupt validator can put on the chain this way without being excluded:
            // it complains about the collectors' root messages of `f` senders (the largest messages).
            deviation(p, keys, "false complaints about f senders in every round", |ctx, _p, mut out| {
                if matches!(ctx.round, Round::Complain(_)) {
                    out.post = Some(pqtr_mpc::protocol::PostBody::Complain((2..2 + p.f()).collect()));
                }
                out
            });
        }
        if has("--fallback") {
            // One corrupt validator takes part in the opening and then withholds its coin.
            deviation(p, keys, "a withheld coin of the claim check", |ctx, _p, mut out| {
                if ctx.plan.kind_is_packed() && ctx.round == Round::Coin(ctx.plan.packed().claim_coin()) {
                    out.post = None;
                }
                out
            });
        }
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
