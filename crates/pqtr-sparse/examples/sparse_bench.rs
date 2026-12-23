//! Concrete wall-clock timing and wire-byte scaling benchmark for `pqtr-sparse`:
//! - `1 - 2^-128` cohort parameterizers (`UncensoredBftUnion`, `CensoredLeader`, `Vandermonde`)
//! - `O(N log N)` radix-2 & 2-coset `NttShamirDomain` multi-point evaluation & `O(k log^2 k)` Lagrange
//! - `O(N log N)` `BluesteinFp2Domain` (`GF(3329^2)`) evaluation
//! - Per-validator wire bytes across `n = 100 .. 100,000` for `SparseLatticePool` & `SparsePackedKemCost`
//! - Measured end-to-end runs: an anonymous key + pool ceremony with signing, and a sparse packed
//!   dealing session with its degree check

use pqtr_core::{Hash, keccak};
use pqtr_sign::lattice::{D, Q, ZQ, verify as sign_verify};
use pqtr_sparse::{
    SparseSeat,
    ntt_shamir::NttShamirDomain,
    packed_kem::{
        BluesteinFp2Domain, Fp2, PackedDealParams, SparsePackedKemCost, SparsePackedKemSession,
    },
    pool::{
        DEAL_DIM, SparsePoolByteModel, combine_sparse, deal_sparse_committee_anon,
        deal_sparse_pool_anon, sign_sparse_partial, verify_sparse_partial,
    },
    sortition::{
        AnonDealerCredential, AnonRoster, AnonTicketSecret, ShuffledTicketBoard, TicketGuard,
        cohort_params, cohort_params_censored_leader, simulate_ticket_shuffle,
        vandermonde_cohort_params,
    },
};
use std::time::Instant;

/// `n` self-generated tickets behind a stand-in shuffle.
fn anon_setup(n: usize, batch: u32, tag: &[u8]) -> (AnonRoster, Vec<AnonDealerCredential>) {
    let perm: Vec<u32> = (0..n as u32)
        .map(|i| ((i as u64 * 7_919 + 13) % n as u64) as u32)
        .collect();
    let mut seen = vec![false; n];
    let perm: Vec<u32> = if perm
        .iter()
        .all(|&s| !std::mem::replace(&mut seen[s as usize], true))
    {
        perm
    } else {
        (0..n as u32).rev().collect()
    };
    let secrets: Vec<AnonTicketSecret> = (0..n as u32)
        .map(|seat| AnonTicketSecret::derive(&keccak(&[tag, &seat.to_le_bytes()]), batch))
        .collect();
    let leaves: Vec<Hash> = secrets.iter().map(|s| s.leaf()).collect();
    let board =
        ShuffledTicketBoard::new(batch, simulate_ticket_shuffle(&leaves, &perm).unwrap()).unwrap();
    let creds = secrets.iter().map(|s| board.claim(s).unwrap()).collect();
    (board.roster(), creds)
}

fn main() {
    let sizes = [100usize, 2_000, 4_096, 16_384, 32_768, 65_536, 100_000];

    println!("=== 1. 128-bit Cohort Parameterization (f = floor((n-1)/3), sec = 128) ===");
    println!(
        "{:>8} {:>7} | {:>6} {:>6} {:>7} {:>7} {:>8} {:>8} | {:>6} {:>7} | {:>7} {:>6} {:>6}",
        "n",
        "f",
        "m_min",
        "m_max",
        "E[M]",
        "E[M_h]",
        "log2_cp",
        "log2_hg",
        "cl_min",
        "cl_E[M]",
        "v_E[M]",
        "v_tD",
        "v_yld"
    );
    for &n in &sizes {
        let f = (n - 1) / 3;
        let cp = cohort_params(n, f, 128).unwrap();
        let cl = cohort_params_censored_leader(n, f, 1, 128).unwrap();
        let min_y = 64.min((n - 2 * f).div_ceil(2).max(1));
        let vc = vandermonde_cohort_params(n, f, min_y, 128).unwrap();
        println!(
            "{:>8} {:>7} | {:>6} {:>6} {:>7.1} {:>7.1} {:>8.2} {:>8.2} | {:>6} {:>7.1} | {:>7.1} {:>6} {:>6.1}",
            n,
            f,
            cp.m_qual_min,
            cp.m_qual_max,
            cp.expected_dealers,
            cp.expected_honest_dealers,
            cp.log2_completeness_fail,
            cp.log2_hypergeom_secrecy_fail,
            cl.m_qual_min,
            cl.expected_dealers,
            vc.expected_dealers,
            vc.t_corrupt_max,
            vc.expected_yield
        );
        if n == 100_000 {
            println!(
                "         exact thresholds at n = 100,000 (p_sort = threshold / 2^128): rank-closed {} (cap {}), censored-leader {} (floor {})",
                cp.threshold_u128, cp.m_qual_max, cl.threshold_u128, cl.m_qual_min
            );
        }
    }

    println!("\n=== 2. NttShamirDomain Multi-Point Evaluation & Fast Lagrange Timing ===");
    println!(
        "{:>8} {:>7} {:>6} | {:>10} {:>12} {:>12} {:>10} | {:>11}",
        "n", "f", "cosets", "1-poly(ms)", "12*256(ms)", "Horner(ms)*", "speedup", "Lag(f+1)ms"
    );
    for &n in &[4_096usize, 16_384, 32_768, 65_536, 100_000] {
        let dom = NttShamirDomain::new(n).unwrap();
        let secret = 123_456_789u32;
        let high: Vec<u32> = (0..dom.f)
            .map(|i| ((i as u64 * 7_919 + 42) % Q as u64) as u32)
            .collect();
        let mut evals = vec![0u32; n];
        let mut scratch = vec![0u32; dom.coset_fft_size];

        // Warmup
        dom.evaluate_scalar_into(secret, &high, &mut evals, &mut scratch);

        let iters = if n <= 16_384 { 50 } else { 20 };
        let t0 = Instant::now();
        for _ in 0..iters {
            dom.evaluate_scalar_into(secret, &high, &mut evals, &mut scratch);
            std::hint::black_box(&evals);
        }
        let one_poly_ms = t0.elapsed().as_secs_f64() * 1e3 / (iters as f64);
        let full_dealer_ms = one_poly_ms * (DEAL_DIM * D) as f64;

        // Measure exact Horner on 32 seats and extrapolate to n seats for 1 scalar polynomial.
        let sample_seats = 32usize;
        let th0 = Instant::now();
        let mut h_acc = 0u32;
        for seat in 0..sample_seats {
            let x = dom.points[seat];
            let mut v = 0u32;
            for &c in high.iter().rev() {
                v = ZQ.add(ZQ.mul(v, x), c);
            }
            v = ZQ.add(ZQ.mul(v, x), secret);
            h_acc ^= v;
        }
        std::hint::black_box(h_acc);
        let horner_1poly_ms = th0.elapsed().as_secs_f64() * 1e3 * (n as f64 / sample_seats as f64);
        let speedup = horner_1poly_ms / one_poly_ms;

        // Measure O(k log^2 k) lagrange_at_zero_fast at k = f + 1 seats.
        let seats: Vec<SparseSeat> = (0..=dom.f as SparseSeat).collect();
        let tl0 = Instant::now();
        let lams = dom.lagrange_at_zero_fast(&seats);
        std::hint::black_box(&lams);
        let lag_ms = tl0.elapsed().as_secs_f64() * 1e3;

        println!(
            "{:>8} {:>7} {:>6} | {:>10.4} {:>12.1} {:>12.2} {:>9.1}x | {:>11.2}",
            n, dom.f, dom.num_cosets, one_poly_ms, full_dealer_ms, horner_1poly_ms, speedup, lag_ms
        );
    }

    println!("\n=== 3. BluesteinFp2Domain (GF(3329^2)) Multi-Point Evaluation Timing ===");
    println!(
        "{:>8} {:>7} | {:>12} {:>12}",
        "n", "deg=f", "1-poly(ms)", "setup(ms)"
    );
    for &n in &[4_096usize, 16_384, 32_768, 100_000] {
        let f = (n - 1) / 3;
        let ts0 = Instant::now();
        let dom = BluesteinFp2Domain::new(n, f, 384).unwrap();
        let setup_ms = ts0.elapsed().as_secs_f64() * 1e3;
        let coeffs: Vec<Fp2> = (0..=f)
            .map(|k| {
                Fp2(
                    pqtr_mpc::field::F(((k * 37 + 11) % 3329) as u16),
                    pqtr_mpc::field::F(((k * 91 + 5) % 3329) as u16),
                )
            })
            .collect();
        let _ = dom.evaluate_all(&coeffs); // warmup
        let iters = if n <= 16_384 { 10 } else { 5 };
        let t0 = Instant::now();
        for _ in 0..iters {
            let ev = dom.evaluate_all(&coeffs);
            std::hint::black_box(&ev);
        }
        let one_ms = t0.elapsed().as_secs_f64() * 1e3 / (iters as f64);
        println!("{:>8} {:>7} | {:>12.3} {:>12.2}", n, f, one_ms, setup_ms);
    }

    println!("\n=== 4. SparseLatticePool Wire-Byte Scaling (sec = 128) ===");
    println!(
        "{:>8} | {:>11} {:>11} {:>11} | {:>12} {:>12} | {:>8}",
        "n", "env(B)", "hdr(B)", "sparse(MiB)", "dense_sn(MiB)", "dense_c1(MiB)", "vs_sign"
    );
    for &n in &sizes {
        let bm = SparsePoolByteModel::analyze(n, 128).unwrap();
        let mib = 1024.0 * 1024.0;
        let ratio =
            (bm.dense_sign_bytes_per_validator as f64) / bm.sparse_total_bytes_per_validator;
        println!(
            "{:>8} | {:>11} {:>11} {:>11.2} | {:>12.2} {:>12.1} | {:>7.1}x",
            n,
            bm.envelope_bytes_per_dealer,
            bm.header_bytes_per_dealer,
            bm.sparse_total_bytes_per_validator / mib,
            (bm.dense_sign_bytes_per_validator as f64) / mib,
            bm.dense_c1_bytes_per_validator / mib,
            ratio
        );
    }

    println!("\n=== 5. SparsePackedKemCost Wire-Byte Scaling (batch = 7,680 keys, sec = 128) ===");
    println!(
        "{:>8} {:>4} {:>4} | {:>10} {:>11} {:>11} {:>10} | {:>8}",
        "n", "ell", "bits", "ligero(B)", "sparse(B/k)", "silent(B/k)", "dense(B/k)", "savings"
    );
    for &n in &sizes {
        let c = SparsePackedKemCost::analyze(n, 7_680, 128).unwrap();
        let ratio = c.flat_dense_bytes_per_validator_per_key / c.sparse_bytes_per_validator_per_key;
        println!(
            "{:>8} {:>4} {:>4} | {:>10} {:>11.1} {:>11.1} {:>10.1} | {:>7.1}x",
            n,
            c.ell_pack,
            c.share_bits,
            c.ligero_opening_bytes_per_session,
            c.sparse_bytes_per_validator_per_key,
            c.sparse_silent_corrupt_bytes_per_key,
            c.flat_dense_bytes_per_validator_per_key,
            ratio
        );
    }

    println!("\n=== 6. Measured anonymous key + pool ceremony and signing (sec = 40) ===");
    println!(
        "{:>6} {:>4} | {:>5} {:>5} {:>5} | {:>10} {:>10} {:>10} | {:>10} {:>11} | {:>8}",
        "n",
        "f",
        "m_min",
        "key",
        "pool",
        "key(ms)",
        "pool(ms)",
        "sign(ms)",
        "verify(ms)",
        "partial(B)",
        "sig(B)"
    );
    for &n in &[64usize, 256] {
        let f = (n - 1) / 3;
        let cp = cohort_params(n, f, 40).unwrap();
        let (roster_k, creds_k) = anon_setup(n, 0, b"bench-key");
        let (roster_p, creds_p) = anon_setup(n, 1, b"bench-pool");
        let t0 = Instant::now();
        let (committee, key_shares, key_cut) = deal_sparse_committee_anon(
            n,
            [0x42; 32],
            &[0xa1; 32],
            &roster_k,
            &creds_k,
            &mut vec![TicketGuard::fresh(); n],
            &cp,
        )
        .unwrap();
        let key_ms = t0.elapsed().as_secs_f64() * 1e3;
        let t0 = Instant::now();
        let (pool_pub, pool_shares, pool_cut) = deal_sparse_pool_anon(
            &committee,
            1,
            &[0xa2; 32],
            &roster_p,
            &creds_p,
            &mut vec![TicketGuard::fresh(); n],
            &cp,
        )
        .unwrap();
        let pool_ms = t0.elapsed().as_secs_f64() * 1e3;
        let msg = b"bench decision";
        let t0 = Instant::now();
        let partials: Vec<_> = (0..=f)
            .map(|seat| {
                sign_sparse_partial(
                    &committee,
                    &pool_pub,
                    &key_shares[seat],
                    pool_shares[seat].clone(),
                    msg,
                )
                .unwrap()
            })
            .collect();
        let sign_ms = t0.elapsed().as_secs_f64() * 1e3 / (f + 1) as f64;
        let t0 = Instant::now();
        for p in &partials {
            verify_sparse_partial(&committee, &pool_pub, msg, p).unwrap();
        }
        let verify_ms = t0.elapsed().as_secs_f64() * 1e3 / (f + 1) as f64;
        let (sig, blames) = combine_sparse(&committee, &pool_pub, msg, &partials);
        let sig = sig.unwrap();
        assert!(blames.is_empty() && sign_verify(&committee.vk, msg, &sig));
        println!(
            "{:>6} {:>4} | {:>5} {:>5} {:>5} | {:>10.1} {:>10.1} {:>10.3} | {:>10.3} {:>11} | {:>8}",
            n,
            f,
            cp.m_qual_min,
            key_cut.len(),
            pool_cut.len(),
            key_ms,
            pool_ms,
            sign_ms,
            verify_ms,
            partials[0].wire_bytes(),
            sig.encode().unwrap().len()
        );
    }

    println!(
        "\n=== 7. Measured sparse packed dealing session (batch = 8 data polys, sec = 40) ==="
    );
    println!(
        "{:>6} {:>4} {:>4} {:>4} | {:>5} {:>4} {:>6} | {:>10} | {:>10} {:>10}",
        "n", "f", "ell", "deg", "cut", "t_D", "yield", "total(ms)", "env(B/seat)", "chk(B/seat)"
    );
    for &(n, ell) in &[(64usize, 8usize), (256, 32)] {
        let params = PackedDealParams::new(n, ell, 8).unwrap();
        let vand = vandermonde_cohort_params(n, params.f, 8, 40).unwrap();
        let (roster, creds) = anon_setup(n, 2, b"bench-kem");
        let seeds: Vec<Hash> = (0..n as u32)
            .map(|s| keccak(&[b"bench-seat", &s.to_le_bytes()]))
            .collect();
        let t0 = Instant::now();
        let run = SparsePackedKemSession::run(
            params,
            &vand,
            &[0xb1; 32],
            &[0xb2; 32],
            &roster,
            &creds,
            &mut vec![TicketGuard::fresh(); n],
            &seeds,
        )
        .unwrap();
        let total_ms = t0.elapsed().as_secs_f64() * 1e3;
        assert_eq!(run.report.accepted.len(), n);
        println!(
            "{:>6} {:>4} {:>4} {:>4} | {:>5} {:>4} {:>6} | {:>10.1} | {:>10} {:>10}",
            n,
            params.f,
            params.ell,
            params.degree,
            run.cut.len(),
            run.t_corrupt_max,
            run.yield_k,
            total_ms,
            run.envelope_bytes_per_seat,
            run.check_bytes_per_seat
        );
    }
}
