//! Sizes and times of C1'' against C1 v2's Prep, on one machine.
//!
//! `c1nm_measure --params r4096|toy --n 100 --f 33 --variant g5|g6|g10|r48 [--threads 4]
//!               [--dealers K] [--receivers K] [--v2-prep] [--enc-trials 64]`
//!
//! `--dealers` / `--receivers` below the full counts measure a sample of dealings and stop
//! before the release (the pool is then not usable).
#![forbid(unsafe_code)]

use c1_nonce_matrix::*;
use pqtr_c1::dealing::DealingSpec;
use pqtr_c1::gauss::ShakeRng;
use pqtr_c1::ibe;
use pqtr_c1::msg::trusted_setup;
use pqtr_c1::params::C1Params;
use pqtr_c1::ring::Poly;
use pqtr_core::sig;
use std::time::Instant;

fn arg(name: &str) -> Option<String> {
    let args: Vec<String> = std::env::args().collect();
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1).cloned())
}

fn flag(name: &str) -> bool {
    std::env::args().any(|a| a == name)
}

fn mib(b: usize) -> f64 {
    b as f64 / (1024.0 * 1024.0)
}

fn print_dealing(label: &str, s: &DealingStats, n: usize) {
    println!("{label}.dealers_run = {}", s.dealers);
    println!(
        "{label}.header_bytes = {} (broadcast by each dealer)",
        s.header_bytes
    );
    println!(
        "{label}.envelope_bytes = {} (one dealer to one validator)",
        s.envelope_bytes
    );
    println!(
        "{label}.deal_cpu_s_per_dealer = {:.3}",
        s.deal_cpu.as_secs_f64() / s.dealers.max(1) as f64
    );
    println!(
        "{label}.check_cpu_ms_per_dealing_per_validator <= {:.2} (wall time times threads, {} checks)",
        1000.0 * s.receive_cpu.as_secs_f64() / s.receives.max(1) as f64,
        s.receives
    );
    let _ = n;
}

fn main() {
    let n: usize = arg("--n").map(|s| s.parse().unwrap()).unwrap_or(100);
    let f: usize = arg("--f")
        .map(|s| s.parse().unwrap())
        .unwrap_or((n - 1) / 3);
    let threads: usize = arg("--threads").map(|s| s.parse().unwrap()).unwrap_or(4);
    let base = match arg("--params").as_deref() {
        Some("toy") => C1Params::TOY_D256,
        _ => C1Params::P_R4096,
    };
    let nm = match arg("--variant").as_deref() {
        Some("g6") => NmParams::G6,
        Some("g10") => NmParams::G10,
        Some("r48") => NmParams::R48,
        _ => NmParams::G5,
    };
    let ctx = Ctx::new(base, n, f, nm);
    let committee = ctx.setup.committee(0).len();
    let dealers: usize = arg("--dealers")
        .map(|s| s.parse().unwrap())
        .unwrap_or(committee);
    let receivers: usize = arg("--receivers").map(|s| s.parse().unwrap()).unwrap_or(n);
    let enc_trials: usize = arg("--enc-trials")
        .map(|s| s.parse().unwrap())
        .unwrap_or(64);
    let p = ctx.setup.params;
    let elem = p.ring_elem_bytes();
    println!(
        "profile = {} (d = {}, q bits = {}), n = {n}, f = {f}, degree = {}",
        p.name,
        p.d,
        p.q_bits,
        ctx.setup.degree()
    );
    println!("variant = {}", nm.name);
    println!(
        "d_bar = {}, log2 sigma_u = {:.2}, log2 sigma_x = {:.2}, sigma_e_deal = {:.2}, log2 sigma_p_deal = {:.2}, nu_u2 = {}",
        nm.d_bar,
        nm.sigma_u.log2(),
        nm.sigma_x.log2(),
        nm.sigma_e_deal,
        p.sigma_p_deal.log2(),
        nm.nu_u2
    );
    println!(
        "ring_element_bytes = {elem}, signature_bytes = {}",
        sig::SIG_LEN
    );

    let mut rng = ShakeRng::from_parts(&[b"c1nm/measure", nm.name.as_bytes()]);
    let (roster, keys) = trusted_setup(n, &[1u8; 32]);
    let mk = trusted_master_key(&ctx, &mut rng);
    let recv: Vec<usize> = (0..receivers).collect();

    if flag("--v2-prep") {
        let spec = DealingSpec::prep(&ctx.setup, 1);
        let s = run_dealing(
            &spec,
            &ctx.shamir,
            &roster,
            &keys,
            &recv,
            dealers,
            threads,
            &mut rng,
            |_, _| {},
        );
        print_dealing("v2.prep", &s, n);
        let per = committee * (s.header_bytes + s.envelope_bytes);
        println!(
            "v2.prep.received_per_validator_per_pool = {per} ({:.2} MiB, {committee} dealers)",
            mib(per)
        );
        println!("v2.prep.pool_state_bytes_per_validator = {}", 3 * elem);
        println!(
            "v2.hot_path_bytes_per_validator = {} (omega {} + zeta {} + 2 signatures), 2 messages",
            3 * elem + 2 * sig::SIG_LEN,
            elem,
            2 * elem
        );
    }

    // ---- Prep'' ----
    let pool = 2u64;
    let spec = prep_spec(&ctx, pool);
    if dealers < committee || receivers < n {
        let s = run_dealing(
            &spec,
            &ctx.shamir,
            &roster,
            &keys,
            &recv,
            dealers,
            threads,
            &mut rng,
            |_, _| {},
        );
        print_dealing("c1nm.prep", &s, n);
        let per = committee * (s.header_bytes + s.envelope_bytes);
        println!(
            "c1nm.prep.received_per_validator_per_pool = {per} ({:.2} MiB, {committee} dealers)",
            mib(per)
        );
        println!(
            "c1nm.prep.pool_state_bytes_per_validator = {}",
            2 * (1 + nm.d_bar) * elem
        );
        println!(
            "c1nm.w_share_bytes = {} (+ signature), once per pool at dealing time",
            (1 + nm.d_bar) * elem
        );
        println!("sampled run: stopping before release");
        return;
    }
    let (mut shares, s) = run_prep(&ctx, &roster, &keys, pool, threads, &mut rng);
    if flag("--worst-dealers") {
        // Stand-in for f malicious committee members who pass V3S at gamma_dec times the honest
        // norm and line their perturbations up: one more dealing, wide and narrow, at
        // f * gamma_dec times the honest width.
        let scale = f as f64 * p.gamma_dec;
        add_dealing_at_width(
            &ctx,
            &mut shares,
            scale * p.sigma_p_deal,
            scale * nm.sigma_e_deal,
            &mut rng,
        );
        println!("worst-dealers: added one dealing at {scale:.1} times the honest widths");
    }
    print_dealing("c1nm.prep", &s, n);
    println!(
        "c1nm.prep.received_per_validator_per_pool = {} ({:.2} MiB, {committee} dealers)",
        s.received_per_validator(),
        mib(s.received_per_validator())
    );
    println!(
        "c1nm.prep.pool_state_bytes_per_validator = {}",
        2 * (1 + nm.d_bar) * elem
    );

    // ---- W certificate, at dealing time ----
    let t = Instant::now();
    let mut w_shares: Vec<Vec<Poly>> = shares.iter().map(|sh| w_share(&ctx, &mk.mpk, sh)).collect();
    let w_share_ms = 1000.0 * t.elapsed().as_secs_f64() / n as f64;
    // The last f validators are corrupt: half of them send a wrong share, half stay silent.
    let silent = f / 2;
    let wrong = f - silent;
    for i in (n - f)..(n - f + wrong) {
        w_shares[i][0].0[0] ^= 1;
    }
    let present: Vec<usize> = (0..n - silent).collect();
    let t = Instant::now();
    let (w, off) = certify_w(&ctx, &present, &w_shares[..n - silent]).expect("W certifies");
    println!(
        "c1nm.w_share_bytes = {} (+ {} signature), once per pool at dealing time",
        (1 + nm.d_bar) * elem,
        sig::SIG_LEN
    );
    println!("c1nm.w_share_cpu_ms = {w_share_ms:.2}");
    println!(
        "c1nm.certify_w_ms = {:.1} ({} shares, {} off the polynomial, {silent} silent)",
        1000.0 * t.elapsed().as_secs_f64(),
        present.len(),
        off.len()
    );

    // ---- one decided identity: one message ----
    let id = pqtr_c1::release::identity(&ctx.setup, 7, &[0xabu8; 32]);
    let ct = ibe::encrypt_with_seed(
        &ctx.ring,
        &mk.mpk,
        &id,
        b"sealed until decided",
        b"",
        [9u8; 32],
    );
    println!(
        "ciphertext.kem_bytes = {} (v2 at nu_u2 = 5: {})",
        ct.kem_bytes.len(),
        C1Params { nu_u2: 5, ..p }.ct_kem_bytes()
    );
    let t = Instant::now();
    let rc = release_ctx(&ctx, &mk.mpk, pool, &w, &id);
    println!(
        "c1nm.derive_ms = {:.1} (hash to u, x_id, w_id, c0; {} re-hash)",
        1000.0 * t.elapsed().as_secs_f64(),
        rc.dv.rehashes
    );
    let t = Instant::now();
    let mut z1: Vec<Poly> = (0..n)
        .map(|i| release_share(&ctx, &rc, &shares[i], &mk.s_shares[i]))
        .collect();
    println!(
        "c1nm.release_share_cpu_ms = {:.3} (after derive)",
        1000.0 * t.elapsed().as_secs_f64() / n as f64
    );
    println!(
        "c1nm.release_message_bytes = {} (+ {} signature): the only message after the decision",
        elem,
        sig::SIG_LEN
    );
    for i in (n - f)..(n - f + wrong) {
        z1[i].0[0] ^= 1;
    }
    let t = Instant::now();
    let (key, off) = combine(&ctx, &mk.mpk, &rc, &present, &z1[..n - silent]).expect("combines");
    println!(
        "c1nm.combine_ms = {:.1} ({} shares, {} off the polynomial)",
        1000.0 * t.elapsed().as_secs_f64(),
        present.len(),
        off.len()
    );
    let t = Instant::now();
    let pt =
        ibe::decrypt(&ctx.ring, &mk.mpk, &ctx.key_bounds(), &id, &key, &ct, b"").expect("decrypts");
    assert_eq!(pt, b"sealed until decided");
    println!("decrypt_ms = {:.1}: ok", 1000.0 * t.elapsed().as_secs_f64());
    let norm = ctx
        .ring
        .norm_sq(&[&key.z_full0, &key.z1, &key.c0, &key.z3])
        .sqrt();
    println!(
        "key_norm = 2^{:.2} (B_z = 2^{:.2})",
        norm.log2(),
        ctx.b_z().log2()
    );
    let (max, rms) = decryption_noise(&ctx, &mk.mpk, &key, &id, enc_trials, &mut rng);
    println!(
        "decryption_noise = max 2^{:.2}, rms 2^{:.2} over {} coefficients; q/4 = 2^{:.2}",
        max.log2(),
        rms.log2(),
        256 * enc_trials,
        (p.q as f64 / 4.0).log2()
    );

    // ---- forks: d_bar + 2 identities on one pool ----
    let k = nm.d_bar + 2;
    let t = Instant::now();
    let mut rcs = vec![rc];
    let mut z1s = vec![key.z1.clone()];
    for i in 1..k {
        let id_i = pqtr_c1::release::identity(&ctx.setup, 7, &[i as u8; 32]);
        let rc_i = release_ctx(&ctx, &mk.mpk, pool, &w, &id_i);
        let sh: Vec<Poly> = (0..=f)
            .map(|v| release_share(&ctx, &rc_i, &shares[v], &mk.s_shares[v]))
            .collect();
        z1s.push(open_at_zero(&ctx, &sh));
        rcs.push(rc_i);
    }
    let views: Vec<ForkView> = rcs
        .iter()
        .zip(&z1s)
        .map(|(rc, z1)| ForkView { rc, z1 })
        .collect();
    let fewer = fork_recover_s(&ctx, &views[..k - 1]).is_some();
    let got = fork_recover_s(&ctx, &views);
    println!(
        "forks: {} identities on one pool: linear algebra gives s: {}; {} identities: {} ({:.1} s)",
        k - 1,
        fewer,
        k,
        got.as_ref() == Some(&mk.s),
        t.elapsed().as_secs_f64()
    );
}
