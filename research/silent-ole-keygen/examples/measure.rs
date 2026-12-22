//! Measurements for `REPORT.md`: seed sizes and expansion time of the correlation generator,
//! and per-member traffic and time of a key-generation session at n = 100.
//!
//! `cargo run --release --example measure -- pcg online full short` for a bounded sample.
//! `pcg log_n=18` selects one (4,16) batch. The full 100-validator run is opt-in
//! (`full large`) and reuses the smaller committee expansions in each larger one.
use libcrux_ml_kem::mlkem768 as kem;
use pqtr_mpc::{
    ext::{EXT_DEG, Ext},
    field::F,
    release::validate_dk_against_ek,
};
use silent_ole_keygen::{
    corr::{Correlations, IdealCorr, consistent},
    mlkem::{MlKem768, decapsulation_key, encapsulation_key},
    pcg::{DealtPcg, QaParams},
    protocol::{Commitments, Honest, Outcome, PrfCoins, Session, Setup, Stage, run},
    rng::{Rng, h256},
};
use std::time::Instant;

const SLOTS_PER_KEY: usize = 6144 + 2 * EXT_DEG;

fn kb(bits: u64) -> f64 {
    bits as f64 / 8000.0
}

fn check_key(s: &mut Session<F, Ext>) {
    let Outcome::Keys(keys) = s.outcome.clone() else {
        panic!("no key: {:?}", s.outcome)
    };
    let ek = encapsulation_key(&keys[0].seed, &keys[0].public);
    let (s_hat, bad) = s.release(0, &mut Honest::new()).expect("release");
    assert!(bad.is_empty());
    let dk = decapsulation_key(&ek, &s_hat);
    validate_dk_against_ek(&ek, &dk).expect("KeyValid");
    let pk = kem::MlKem768PublicKey::from(ek);
    let (ct, ss) = kem::encapsulate(&pk, [9u8; 32]);
    assert_eq!(
        kem::decapsulate(&kem::MlKem768PrivateKey::from(dk), &ct),
        ss
    );
}

fn pcg() {
    println!("## correlation generator: one pair, one thread, CPU time");
    println!(
        "c t log2(N) | keys/batch | seed per pair side (kB) | per key (B) | setup (s) | expand per side (s) | per key per pair side (ms)"
    );
    let selected = std::env::args().find_map(|a| {
        a.strip_prefix("log_n=")
            .map(|n| n.parse::<u32>().expect("log_n"))
    });
    for (c, log_t) in [(4usize, 4u32), (2, 6)] {
        for log_n in [13u32, 16, 18, 20] {
            if selected.is_some_and(|n| log_n != n || c != 4) {
                continue;
            }
            if std::env::args().any(|x| x == "sample") && (log_n > 18 || c != 4) {
                continue;
            }
            if std::env::args().any(|x| x == "short") && (log_n > 16 || c != 4) {
                continue;
            }
            let params = QaParams { log_n, c, log_t };
            let dealt = DealtPcg::deal(params, 2, b"public", b"measure", None, 1);
            assert!(consistent(
                &[dealt.member(0), dealt.member(1)],
                params.n(),
                params.n(),
                4
            ));
            let keys = (params.n() as f64 * (1.0 - 1.0 / 3329.0) / SLOTS_PER_KEY as f64)
                .floor()
                .max(1.0);
            let side = dealt.stats.expand.as_secs_f64() / 2.0;
            let st = &dealt.stats;
            let setup_bytes = st.setup_bits.iter().sum::<u64>() as f64 / 16.0 / keys;
            println!(
                "mean setup per partner per key {setup_bytes:.2} B, {:.3} ms, transcript {} B before signatures",
                st.keygen.as_secs_f64() * 500.0 / keys,
                st.log_bytes
            );
            println!(
                "setup bits by member {:?}, seed bits per pair side {}, per member {}",
                dealt.stats.setup_bits, dealt.stats.pair_side_bits, dealt.stats.seed_bits[0]
            );
            println!(
                "{c} {} {log_n} | {keys} | {:.1} | {:.0} | {:.2} | {:.2} | {:.1}",
                params.t(),
                kb(dealt.stats.pair_side_bits),
                dealt.stats.pair_side_bits as f64 / 8.0 / keys,
                dealt.stats.keygen.as_secs_f64(),
                side,
                side * 1000.0 / keys,
            );
        }
    }
}

fn report(name: &str, n: usize, members: usize, s: &Session<F, Ext>, wall: f64) {
    let stages = [
        Stage::Products,
        Stage::Deal,
        Stage::Conversion,
        Stage::Fingerprint,
        Stage::Mac,
        Stage::Output,
    ];
    let member = 0;
    let outsider = n - 1;
    // The release vote is a separate, later message.
    let generation =
        |who: usize| -> u64 { stages.iter().map(|&st| s.traffic.stage(st, who)).sum() };
    let line = |who: usize| -> String {
        let per: Vec<String> = stages
            .iter()
            .map(|&st| format!("{:.2}", kb(s.traffic.stage(st, who))))
            .collect();
        format!("{} | {:.2}", per.join(" | "), kb(generation(who)))
    };
    println!(
        "{name} n={n} committee={members} | member: {} | simulation of all parties {wall:.1} s",
        line(member)
    );
    println!(
        "bits member={} products={} zero slots={}",
        generation(member),
        s.traffic.stage(Stage::Products, member),
        s.public.zero_opens[member].len()
    );
    println!(
        "generation signatures across validators {}, ML-DSA bytes/signature {}",
        s.traffic.signatures - n,
        pqtr_core::sig::SIG_LEN
    );
    if members < n {
        println!(
            "{name} n={n} committee={members} | validator outside: {}",
            line(outsider)
        );
    }
    let mean: f64 = (0..n).map(|j| kb(generation(j))).sum::<f64>() / n as f64;
    println!("{name} n={n} committee={members} | mean over all validators {mean:.2} kB");
}

fn online() {
    println!("## one key, ideal correlations: kB sent per party by stage");
    println!("columns: products | deal | conversion | commit+fingerprint | MAC | output | total");
    let shape = MlKem768::new();
    let n = 100;
    for members in [34usize, 67, 100] {
        let slots = SLOTS_PER_KEY + 14;
        let corr = IdealCorr::<F, Ext>::sample(
            members,
            slots,
            4,
            2 * EXT_DEG,
            &mut Rng::new(&[b"measure", &[members as u8]]),
        );
        let setup = Setup {
            n,
            committee: (0..members).collect(),
            keys: 1,
            shape: &shape,
            corr: &corr,
            session: h256(&[b"measure"]),
            commitments: Commitments::Hash,
        };
        let start = Instant::now();
        let mut s = run(
            &setup,
            &mut PrfCoins(h256(&[b"pairwise"])),
            &mut Honest::new(),
        );
        let wall = start.elapsed().as_secs_f64();
        check_key(&mut s);
        report("ideal", n, members, &s, wall);
        let rel = kb(s.traffic.stage(Stage::Release, 0));
        println!("ideal n={n} committee={members} | release vote {rel:.2} kB");
    }
}

fn full(threads: usize) {
    println!(
        "## one key end to end with expanded seeds (silent random OT), c = 4, t = 16, N = 2^13"
    );
    let shape = MlKem768::new();
    let large = std::env::args().any(|a| a == "large");
    let n = if large { 100 } else { 7 };
    let params = QaParams {
        log_n: 13,
        c: 4,
        log_t: 4,
    };
    let sizes: &[usize] = if large { &[34, 67, 100] } else { &[4] };
    let start = Instant::now();
    let mut report_one = |corr: &DealtPcg| {
        let members = corr.members();
        let dealt = start.elapsed().as_secs_f64();
        assert!(consistent(
            &(0..members).map(|i| corr.member(i)).collect::<Vec<_>>(),
            params.n(),
            params.n(),
            4
        ));
        let st = &corr.stats;
        println!(
            "setup bits by member {:?}, pair logs {} bytes before signatures",
            st.setup_bits, st.log_bytes
        );
        println!(
            "dealt committee={members}: {} pairs, wall {dealt:.0} s on {threads} threads; seed per member {:.1} MB; expansion CPU per member (its {} pair sides) {:.2} s; setup CPU per pair {:.3} s",
            st.pairs,
            kb(st.seed_bits[0]) / 1000.0,
            members - 1,
            st.expand.as_secs_f64() / 2.0 / st.pairs as f64 * (members - 1) as f64,
            st.keygen.as_secs_f64() / st.pairs as f64,
        );
        let setup = Setup {
            n,
            committee: (0..members).collect(),
            keys: 1,
            shape: &shape,
            corr,
            session: h256(&[b"measure full"]),
            commitments: Commitments::Hash,
        };
        let start = Instant::now();
        let mut s = run(
            &setup,
            &mut PrfCoins(h256(&[b"pairwise"])),
            &mut Honest::new(),
        );
        let wall = start.elapsed().as_secs_f64();
        check_key(&mut s);
        report("expanded", n, members, &s, wall);
    };
    let tape = b"measure full";
    let seeds = (0..*sizes.last().unwrap())
        .map(|i| h256(&[b"simulated private seed", tape, &(i as u64).to_le_bytes()]))
        .collect();
    let corr = DealtPcg::prefixes(
        params,
        seeds,
        b"public",
        h256(&[b"OT context", tape]),
        None,
        threads,
        &sizes[..sizes.len() - 1],
        &mut report_one,
    );
    report_one(&corr);
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let want = |w: &str| args.is_empty() || args.iter().any(|a| a == w);
    if want("pcg") {
        pcg();
    }
    if want("online") {
        online();
    }
    if want("full") {
        full(18);
    }
}
