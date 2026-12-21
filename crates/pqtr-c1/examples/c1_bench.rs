//! Reproducible C1 size and wall-clock benchmark harness at `n = 100` (`t = 67`)
//! and (when `--n2000` is passed) one explicit scaling run at `n = 2000` (`t = 1334`).

use pqtr_c1::*;
use std::time::Instant;

fn bench_n100_profile(params: C1Params, full_v3s_dkg: bool) {
    let (n, t, f) = (100usize, 67usize, 33usize);
    let ring = RingCtx::new(params);
    println!("==================================================================");
    println!(
        "Profile: {} (d={}, k={}, q_bits={}, n={}, t={}, f={})",
        params.name, RING_DEG, params.k, params.q_bits, n, t, f
    );
    println!(
        "Wire sizes: mpk = {} B ({:.2} KiB), ct_kem = {} B ({:.2} KiB), Pre = 32 B + {} B ({:.2} KiB), Rel = {} B ({:.2} KiB) [compact = {} B ({:.2} KiB)]",
        params.mpk_bytes(),
        params.mpk_bytes() as f64 / 1024.0,
        params.ct_kem_bytes(),
        params.ct_kem_bytes() as f64 / 1024.0,
        params.pre_share_bytes(),
        params.pre_share_bytes() as f64 / 1024.0,
        params.rel_share_bytes(),
        params.rel_share_bytes() as f64 / 1024.0,
        params.rel_compact_bytes(),
        params.rel_compact_bytes() as f64 / 1024.0,
    );

    let cfg = DkgConfig::standard(n, t);
    let t_dkg = Instant::now();
    let (dkg, single_dkg_ms) = if full_v3s_dkg {
        let out = run_dkg_v3s(&ring, &cfg, n, &[0x11; 32]).expect("DKG succeeds");
        let elapsed = t_dkg.elapsed().as_secs_f64() * 1000.0;
        (out, elapsed / (n as f64))
    } else {
        run_dkg_fast_honest(&ring, n, t, n, &[0x11; 32]).expect("DKG succeeds")
    };
    let dkg_total_ms = t_dkg.elapsed().as_secs_f64() * 1000.0;

    let t_prep = Instant::now();
    let prep = run_prep_v3s(
        &ring,
        &cfg,
        0,
        f + 1,
        PerturbationMode::StandardK1,
        &[0x22; 32],
    )
    .expect("Prep succeeds");
    let prep_total_ms = t_prep.elapsed().as_secs_f64() * 1000.0;

    println!(
        "  DKG  ({} dealers, full_v3s={}): total = {:.2} ms (1-dealer V3S+verify = {:.2} ms), cluster traffic = {:.2} MiB",
        n,
        full_v3s_dkg,
        dkg_total_ms,
        single_dkg_ms,
        dkg.total_deal_bytes as f64 / (1024.0 * 1024.0),
    );
    println!(
        "  Prep ({} dealers, full_v3s=true): total = {:.2} ms ({:.2} ms/dealer), slot traffic = {:.2} MiB",
        f + 1,
        prep_total_ms,
        prep_total_ms / ((f + 1) as f64),
        prep.total_prep_bytes as f64 / (1024.0 * 1024.0),
    );

    let mut cluster = BftCluster::from_dkg(ring.clone(), n, t, dkg);
    cluster.install_prep(prep);

    let id = b"eth2/slot-1048576/condition-0x99aabbcc";
    let payload = [0x42u8; 256];
    let aad = b"bft-header";

    let t_enc = Instant::now();
    let ct = encrypt(&ring, &cluster.mpk, id, &payload, aad, [0x33; 32]);
    let enc_ms = t_enc.elapsed().as_secs_f64() * 1000.0;

    // Single-validator `Pre` + commitment
    let bh = [0x44; 32];
    let t_pre1 = Instant::now();
    let pre0 = cluster.nodes[0]
        .produce_pre_share(&ring, &cluster.mpk, 0, bh, id)
        .unwrap();
    let _cmt0 = pre0.prevote_commitment(params);
    let pre_one_ms = t_pre1.elapsed().as_secs_f64() * 1000.0;

    let all_n: Vec<usize> = (0..n).collect();
    let t_fin = Instant::now();
    let (cert, pre_shares) = cluster
        .finalize_identity(C1PreMode::Commit, 0, bh, id, &all_n)
        .unwrap();
    let finalize_all_ms = t_fin.elapsed().as_secs_f64() * 1000.0;

    let t_rel1 = Instant::now();
    let rel0 = cluster.nodes[0]
        .release_on_finality(&ring, &cluster.mpk, &cert, t)
        .unwrap();
    let rel_one_ms = t_rel1.elapsed().as_secs_f64() * 1000.0;

    let rest_parties: Vec<usize> = (1..n).collect();
    let mut all_rels = Vec::with_capacity(n);
    all_rels.push(rel0);
    all_rels.extend(cluster.collect_releases(&cert, &rest_parties).unwrap());

    // Happy-path `Comb` on `t = 67` shares (with `VerParity`)
    let t_comb_clean = Instant::now();
    let (id_key, _) = combine_release_shares(
        &ring,
        &cluster.mpk,
        n,
        t,
        id,
        &cert.w_id,
        &all_rels[..t],
        Some((&cluster.vks, &pre_shares)),
    )
    .unwrap();
    let comb_clean_ms = t_comb_clean.elapsed().as_secs_f64() * 1000.0;

    // Worst-case `Comb` on `100` shares with `16` kernel-preserving malicious errors!
    let mut noisy_rels = all_rels;
    for (idx, r) in noisy_rels[..16].iter_mut().enumerate() {
        corrupt_release_kernel_preserving(&ring, &cluster.mpk, r, idx as u64 + 1);
    }
    let t_comb_rs = Instant::now();
    let (id_key_rs, _) = combine_release_shares(
        &ring,
        &cluster.mpk,
        n,
        t,
        id,
        &cert.w_id,
        &noisy_rels,
        Some((&cluster.vks, &pre_shares)),
    )
    .unwrap();
    let comb_rs_ms = t_comb_rs.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(id_key, id_key_rs);

    let t_dec = Instant::now();
    let opened = decrypt(&ring, &cluster.mpk, id, &id_key, &ct, aad).unwrap();
    let dec_ms = t_dec.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(opened, payload);

    println!(
        "  Enc (256 B payload -> {} B total ct): {:.3} ms",
        ct.byte_len(),
        enc_ms
    );
    println!(
        "  Pre (1 validator): {:.3} ms | Pre+Commit+Combine ({} validators): {:.2} ms",
        pre_one_ms, n, finalize_all_ms
    );
    println!("  Rel (1 validator, w/ zeroize): {:.3} ms", rel_one_ms);
    println!(
        "  Comb (t={} clean, w/ VerParity): {:.2} ms | Comb (n=100, 16 kernel RS errors): {:.2} ms",
        t, comb_clean_ms, comb_rs_ms
    );
    println!("  Dec (w/ KeyValid + FO re-enc check): {:.3} ms", dec_ms);
}

fn bench_n2000_once() {
    let params = C1Params::K10_ACTIVE_V3S_N2000;
    let (n, t, f) = (2000usize, 1334usize, 666usize);
    let ring = RingCtx::new(params);
    println!("==================================================================");
    println!(
        "Scaling Run: {} (d={}, k={}, q_bits={}, n={}, t={}, f={})",
        params.name, RING_DEG, params.k, params.q_bits, n, t, f
    );
    println!(
        "Wire sizes: mpk = {} B ({:.2} KiB), ct_kem = {} B ({:.2} KiB), Pre = 32 B + {} B ({:.2} KiB), Rel = {} B ({:.2} KiB) [compact = {} B ({:.2} KiB)]",
        params.mpk_bytes(),
        params.mpk_bytes() as f64 / 1024.0,
        params.ct_kem_bytes(),
        params.ct_kem_bytes() as f64 / 1024.0,
        params.pre_share_bytes(),
        params.pre_share_bytes() as f64 / 1024.0,
        params.rel_share_bytes(),
        params.rel_share_bytes() as f64 / 1024.0,
        params.rel_compact_bytes(),
        params.rel_compact_bytes() as f64 / 1024.0,
    );

    let t_dkg = Instant::now();
    let (dkg, single_dkg_ms) =
        run_dkg_fast_honest(&ring, n, t, n, &[0x51; 32]).expect("n=2000 DKG succeeds");
    let dkg_sim_ms = t_dkg.elapsed().as_secs_f64() * 1000.0;

    let t_prep = Instant::now();
    let (prep, single_prep_ms) = run_prep_fast_honest(
        &ring,
        n,
        t,
        0,
        f + 1,
        PerturbationMode::StandardK1,
        &[0x52; 32],
    )
    .expect("n=2000 Prep succeeds");
    let prep_sim_ms = t_prep.elapsed().as_secs_f64() * 1000.0;

    println!(
        "  DKG  (n=2000): 1-dealer V3S+2048-FFT+verify = {:.2} ms, aggregate sim = {:.2} ms, cluster traffic = {:.2} GiB",
        single_dkg_ms,
        dkg_sim_ms,
        dkg.total_deal_bytes as f64 / (1024.0 * 1024.0 * 1024.0),
    );
    println!(
        "  Prep (667 dealers -> 2000 parties): 1-dealer V3S+2048-FFT+verify = {:.2} ms, aggregate sim = {:.2} ms, slot traffic = {:.2} GiB",
        single_prep_ms,
        prep_sim_ms,
        prep.total_prep_bytes as f64 / (1024.0 * 1024.0 * 1024.0),
    );

    let mut cluster = BftCluster::from_dkg(ring.clone(), n, t, dkg);
    cluster.install_prep(prep);

    let id = b"eth2-2000/slot-2097152/condition-0xfeedface";
    let payload = [0x7au8; 256];
    let aad = b"bft-header-2000";

    let t_enc = Instant::now();
    let ct = encrypt(&ring, &cluster.mpk, id, &payload, aad, [0x53; 32]);
    let enc_ms = t_enc.elapsed().as_secs_f64() * 1000.0;

    let bh = [0x54; 32];
    let quorum_t: Vec<usize> = (0..t).collect();

    let t_pre1 = Instant::now();
    let pre0 = cluster.nodes[0]
        .produce_pre_share(&ring, &cluster.mpk, 0, bh, id)
        .unwrap();
    let _cmt0 = pre0.prevote_commitment(params);
    let pre_one_ms = t_pre1.elapsed().as_secs_f64() * 1000.0;

    let t_fin = Instant::now();
    let (cert, pre_shares) = cluster
        .finalize_identity(C1PreMode::Commit, 0, bh, id, &quorum_t)
        .unwrap();
    let finalize_quorum_ms = t_fin.elapsed().as_secs_f64() * 1000.0;

    let t_rel1 = Instant::now();
    let rel0 = cluster.nodes[0]
        .release_on_finality(&ring, &cluster.mpk, &cert, t)
        .unwrap();
    let rel_one_ms = t_rel1.elapsed().as_secs_f64() * 1000.0;

    let mut rel_shares = Vec::with_capacity(t);
    rel_shares.push(rel0);
    rel_shares.extend(cluster.collect_releases(&cert, &quorum_t[1..]).unwrap());

    let t_comb_no_parity = Instant::now();
    let (id_key, _) =
        combine_release_shares(&ring, &cluster.mpk, n, t, id, &cert.w_id, &rel_shares, None)
            .unwrap();
    let comb_no_parity_ms = t_comb_no_parity.elapsed().as_secs_f64() * 1000.0;

    let t_comb_parity = Instant::now();
    let (id_key_p, _) = combine_release_shares(
        &ring,
        &cluster.mpk,
        n,
        t,
        id,
        &cert.w_id,
        &rel_shares,
        Some((&cluster.vks, &pre_shares)),
    )
    .unwrap();
    let comb_parity_ms = t_comb_parity.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(id_key, id_key_p);

    let t_dec = Instant::now();
    let opened = decrypt(&ring, &cluster.mpk, id, &id_key, &ct, aad).unwrap();
    let dec_ms = t_dec.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(opened, payload);

    println!(
        "  Enc (256 B payload -> {} B total ct): {:.3} ms",
        ct.byte_len(),
        enc_ms
    );
    println!(
        "  Pre (1 validator): {:.3} ms | Pre+Commit+Combine (t={} quorum): {:.2} ms",
        pre_one_ms, t, finalize_quorum_ms
    );
    println!("  Rel (1 validator, w/ zeroize): {:.3} ms", rel_one_ms);
    println!(
        "  Comb (t={} Lagrange): {:.2} ms | Comb (t={} w/ 1334 VerParity checks): {:.2} ms",
        t, comb_no_parity_ms, t, comb_parity_ms
    );
    println!("  Dec (w/ KeyValid + FO re-enc check): {:.3} ms", dec_ms);
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--n2000") {
        bench_n2000_once();
    } else {
        bench_n100_profile(C1Params::K8_TIGHT_128, true);
        bench_n100_profile(C1Params::K10_ACTIVE_V3S_128, true);
    }
}
