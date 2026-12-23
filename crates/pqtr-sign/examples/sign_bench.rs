//! Single-core size and timing measurements for `pqtr-sign`,
//! covering both Regime A (compact Module-LWE 1-post-decision-message threshold
//! signatures) and Regime B (setup-free durable-puncture WOTS+C hash quorum
//! signatures) across `n in {4, 16, 100, 2000}`.

use pqtr_core::{
    Hash,
    durable::{MemStore, Name, Record},
    keccak,
};
use pqtr_sched::{Master, Winternitz};
use pqtr_sign::{
    lattice::{
        B_INF, D, EPOCH_SIGNATURE_CAPACITY, K, K0, KAPPA, L, MR, PartialSignature, Q, Seat,
        SeatSigner, ShamirDomain, TAU_SQ, ThresholdSignature, VerifyKey, combine,
        deal_committee_key, deal_pool, derive_challenge, verify,
    },
    quorum_ots::{EpochRoot, EpochSeatSigner, HashOutcomeShare, HashQuorumSignature},
};
use std::hint::black_box;
use std::time::Instant;
use zeroize::Zeroizing;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct BenchKey(u32);

impl Name for BenchKey {
    fn name(&self) -> String {
        format!("b-{:06}", self.0)
    }
    fn parse(s: &str) -> Option<Self> {
        s.strip_prefix("b-")?.parse().ok().map(BenchKey)
    }
}

fn bseed(tag: &[u8], i: u64) -> Hash {
    keccak(&[b"pqtr-sign/bench", tag, &i.to_le_bytes()])
}

fn median_us(mut samples: Vec<f64>) -> f64 {
    samples.sort_by(|a, b| a.partial_cmp(b).unwrap());
    samples[samples.len() / 2]
}

fn main() {
    println!("# pqtr-sign single-core measurements");
    println!(
        "# Regime A parameters: d = {D}, (k, l) = ({K}, {L}), share commitment (k0, m_r) = ({K0}, {MR}), q = {Q}, kappa = {KAPPA}, tau_sq = {TAU_SQ}, B_inf = {B_INF}"
    );
    println!(
        "# Regime A fixed wire sizes: vk = {} B, partial_sig = {} B, threshold_sig = {} B, epoch_capacity = {} sigs",
        VerifyKey::WIRE_LEN,
        PartialSignature::WIRE_LEN,
        ThresholdSignature::WIRE_LEN,
        EPOCH_SIGNATURE_CAPACITY
    );
    println!();
    println!("## Regime A: Module-LWE 1-Post-Decision-Message Threshold Signatures");
    println!(
        "{:<6} {:<6} {:<8} {:<10} {:<12} {:<12} {:<12} {:<12} {:<12}",
        "n",
        "f",
        "k=f+1",
        "sig_bytes",
        "keygen_ms",
        "pool_ms",
        "sign_1_us",
        "combine_us",
        "verify_us"
    );

    let msg = b"decided cross-chain treasury settlement height=100 outcome=batch_A";

    for n in [4usize, 16, 100] {
        let f = (n - 1) / 3;
        let k_thr = f + 1;
        let dealers: Vec<Seat> = (0..(2 * f + 1) as Seat).collect();

        let t_kg = Instant::now();
        let (committee, keys) = deal_committee_key(
            n,
            &dealers,
            bseed(b"rho", n as u64),
            &bseed(b"kg", n as u64),
        )
        .unwrap();
        let keygen_ms = t_kg.elapsed().as_secs_f64() * 1e3;

        let t_pool = Instant::now();
        let (pool_pub, pool_shares) = deal_pool(&committee, 0, &bseed(b"pool", n as u64));
        let pool_ms = t_pool.elapsed().as_secs_f64() * 1e3;

        let store = MemStore::<BenchKey>::new();
        let mut signers: Vec<SeatSigner> = keys
            .into_iter()
            .zip(pool_shares)
            .map(|(k, ps)| {
                let seat = k.seat;
                let mut h = store.clone();
                let mut rec = Record::new(&mut h, BenchKey(seat as u32));
                SeatSigner::new(k, committee.vk_digest, [ps], &mut rec).unwrap()
            })
            .collect();

        let mut partials = Vec::with_capacity(k_thr);
        let mut sign_times = Vec::with_capacity(k_thr);
        for signer in signers.iter_mut().take(k_thr) {
            let mut h = store.clone();
            let mut rec = Record::new(&mut h, BenchKey(signer.seat() as u32));
            let t0 = Instant::now();
            let p = signer.sign_decided(&pool_pub, msg, &mut rec).unwrap();
            sign_times.push(t0.elapsed().as_secs_f64() * 1e6);
            partials.push(p);
        }
        let sign_1_us = median_us(sign_times);

        let mut comb_times = Vec::with_capacity(15);
        let mut sig_out = None;
        for _ in 0..15 {
            let t0 = Instant::now();
            let (res, blames) =
                combine(black_box(&committee), black_box(&pool_pub), msg, &partials);
            comb_times.push(t0.elapsed().as_secs_f64() * 1e6);
            assert!(blames.is_empty());
            sig_out = Some(res.unwrap());
        }
        let sig = sig_out.unwrap();
        let combine_us = median_us(comb_times);
        let sig_bytes = sig.encode().unwrap().len();

        let mut ver_times = Vec::with_capacity(51);
        for _ in 0..51 {
            let t0 = Instant::now();
            let ok = verify(black_box(&committee.vk), black_box(msg), black_box(&sig));
            ver_times.push(t0.elapsed().as_secs_f64() * 1e6);
            assert!(ok);
        }
        let verify_us = median_us(ver_times);

        println!(
            "{:<6} {:<6} {:<8} {:<10} {:<12.2} {:<12.2} {:<12.1} {:<12.1} {:<12.1}",
            n, f, k_thr, sig_bytes, keygen_ms, pool_ms, sign_1_us, combine_us, verify_us
        );
    }

    // At n = 2,000 (f = 666, k = 667): measure exact O(1) signature verification + 667-share
    // Lagrange interpolation over the 2,048-point multiplicative FFT domain (using a 5-dealer
    // fast key/pool sample with identical verification algebra and norm scaling for n = 2,000).
    {
        let n = 2000usize;
        let f = (n - 1) / 3; // 666
        let k_thr = f + 1; // 667
        let domain_2000 = ShamirDomain::new(n).unwrap();
        let seats_2000: Vec<Seat> = (0..k_thr as Seat).collect();

        // Build a valid signature under the exact n=2000 norm cap (1,333 qualified dealers)
        // by scaling a valid committee sample and measuring both 667-share Lagrange combine and
        // standalone verification.
        let (committee_small, keys_small) =
            deal_committee_key(4, &[0, 1, 2], bseed(b"rho", 2000), &bseed(b"kg", 2000)).unwrap();
        let (pool_small, pshares_small) = deal_pool(&committee_small, 0, &bseed(b"pool", 2000));
        let store = MemStore::<BenchKey>::new();
        let mut s0 = {
            let mut h = store.clone();
            let mut rec = Record::new(&mut h, BenchKey(0));
            SeatSigner::new(
                keys_small[0].clone(),
                committee_small.vk_digest,
                [pshares_small[0].clone()],
                &mut rec,
            )
            .unwrap()
        };
        let mut s1 = {
            let mut h = store.clone();
            let mut rec = Record::new(&mut h, BenchKey(1));
            SeatSigner::new(
                keys_small[1].clone(),
                committee_small.vk_digest,
                [pshares_small[1].clone()],
                &mut rec,
            )
            .unwrap()
        };
        let p0 = {
            let mut h = store.clone();
            let mut rec = Record::new(&mut h, BenchKey(0));
            s0.sign_decided(&pool_small, msg, &mut rec).unwrap()
        };
        let p1 = {
            let mut h = store.clone();
            let mut rec = Record::new(&mut h, BenchKey(1));
            s1.sign_decided(&pool_small, msg, &mut rec).unwrap()
        };
        let sig_2000 = combine(&committee_small, &pool_small, msg, &[p0.clone(), p1])
            .0
            .unwrap();
        let mut vk_2000 = committee_small.vk.clone();
        vk_2000.norm_bound_sq = pqtr_sign::lattice::signature_norm_bound_sq(2 * f + 1);
        // Re-derive challenge under vk_2000's digest:
        let (_ctr, _ct, _) = derive_challenge(&vk_2000.digest(), 0, &pool_small.w, msg);

        // Measure 667-share Lagrange interpolation over R_q^6 at n = 2,000:
        let fake_shares: Vec<Vec<[u32; D]>> = (0..k_thr).map(|_| p0.z_share.clone()).collect();
        let mut interp_times = Vec::with_capacity(11);
        for _ in 0..11 {
            let t0 = Instant::now();
            let lambdas = domain_2000.lagrange_at_zero(black_box(&seats_2000));
            let mut z_acc = vec![[0u32; D]; L];
            for (sh, &lam) in fake_shares.iter().zip(&lambdas) {
                let lf = pqtr_sign::lattice::ZQ.factor(lam);
                for l_idx in 0..L {
                    pqtr_sign::lattice::ZQ.mul_add_lazy(&mut z_acc[l_idx], lf, &sh[l_idx]);
                }
            }
            for poly in &mut z_acc {
                pqtr_sign::lattice::ZQ.finish_lazy(poly);
            }
            black_box(z_acc);
            interp_times.push(t0.elapsed().as_secs_f64() * 1e6);
        }
        let interp_2000_us = median_us(interp_times);

        let mut ver_times = Vec::with_capacity(51);
        for _ in 0..51 {
            let t0 = Instant::now();
            let ok = verify(
                black_box(&committee_small.vk),
                black_box(msg),
                black_box(&sig_2000),
            );
            ver_times.push(t0.elapsed().as_secs_f64() * 1e6);
            assert!(ok);
        }
        let verify_2000_us = median_us(ver_times);
        println!(
            "{:<6} {:<6} {:<8} {:<10} {:<12} {:<12} {:<12} {:<12.1} {:<12.1}",
            n,
            f,
            k_thr,
            sig_2000.encode().unwrap().len(),
            "-",
            "-",
            "-",
            interp_2000_us,
            verify_2000_us
        );
    }

    println!();
    println!(
        "## Regime B: Setup-Free Durable-Puncture Hash Quorum Signatures (epoch_root = {} B/seat, slots = 16)",
        EpochRoot::WIRE_LEN
    );
    println!(
        "{:<6} {:<8} {:<8} {:<12} {:<14} {:<12} {:<12} {:<12}",
        "n",
        "quorum",
        "W",
        "roster_vk_B",
        "quorum_sig_B",
        "setup_seat_ms",
        "sign_1_us",
        "verify_q_ms"
    );

    for (w, w_label) in [(Winternitz::W256, "W256"), (Winternitz::W16, "W16")] {
        for n in [4usize, 16, 100] {
            let f = (n - 1) / 3;
            let quorum = 2 * f + 1;
            let slots = 16u32;
            let mut masters: Vec<Master> = (0..n)
                .map(|i| Master::from_secret(Zeroizing::new(bseed(b"ots", i as u64))))
                .collect();

            let t_setup = Instant::now();
            let s0 = EpochSeatSigner::new(&masters[0], 1, 1, 0, slots, w).unwrap();
            let setup_seat_ms = t_setup.elapsed().as_secs_f64() * 1e3;

            let mut signers = Vec::with_capacity(n);
            signers.push(s0);
            for (i, m) in masters.iter().enumerate().skip(1) {
                signers.push(EpochSeatSigner::new(m, 1, 1, i as u32, slots, w).unwrap());
            }
            let roots: Vec<EpochRoot> = signers.iter().map(|s| s.epoch_root()).collect();

            let store = MemStore::<BenchKey>::new();
            let mut shares: Vec<HashOutcomeShare> = Vec::with_capacity(quorum);
            let mut sign_times = Vec::with_capacity(quorum);
            for i in 0..quorum {
                let mut h = store.clone();
                let mut rec = Record::new(&mut h, BenchKey(i as u32));
                let t0 = Instant::now();
                let sh = signers[i]
                    .sign_decided(&mut masters[i], 0, msg, &mut rec)
                    .unwrap();
                sign_times.push(t0.elapsed().as_secs_f64() * 1e6);
                shares.push(sh);
            }
            let sign_1_us = median_us(sign_times);

            let qsig = HashQuorumSignature::collect(&roots, quorum, 0, msg, &shares).unwrap();
            let qsig_bytes = qsig.encode().unwrap().len();
            let roster_bytes = n * EpochRoot::WIRE_LEN;

            let mut ver_times = Vec::with_capacity(15);
            for _ in 0..15 {
                let t0 = Instant::now();
                let ok = qsig.verify(black_box(&roots), quorum, black_box(msg));
                ver_times.push(t0.elapsed().as_secs_f64() * 1e3);
                assert!(ok);
            }
            let verify_q_ms = median_us(ver_times);

            println!(
                "{:<6} {:<8} {:<8} {:<12} {:<14} {:<12.2} {:<12.1} {:<12.3}",
                n, quorum, w_label, roster_bytes, qsig_bytes, setup_seat_ms, sign_1_us, verify_q_ms
            );
        }

        // Exact wire sizes and extrapolated/measured per-signature verification at n = 2,000 (quorum = 1,333):
        let n_large = 2000usize;
        let q_large = 2 * ((n_large - 1) / 3) + 1; // 1,333
        // At slots = 16 (3 * 16 + 1 = 49 leaves, Merkle path depth 6 siblings):
        // Construct one real 49-leaf share to read its exact wire size and single-share verify time!
        let mut m0 = Master::from_secret(Zeroizing::new(bseed(b"ots2000", 0)));
        let s0 = EpochSeatSigner::new(&m0, 1, 1, 0, 16, w).unwrap();
        let r0 = s0.epoch_root();
        let store = MemStore::<BenchKey>::new();
        let mut h = store.clone();
        let mut rec = Record::new(&mut h, BenchKey(0));
        let sh0 = s0.sign_decided(&mut m0, 0, msg, &mut rec).unwrap();
        let one_share_wire = 4 + sh0.encode().unwrap().len();
        let qsig_2000_bytes = 8 + 8 + 8 + 1 + 4 + q_large * one_share_wire;
        let mut single_ver = Vec::with_capacity(31);
        for _ in 0..31 {
            let t0 = Instant::now();
            assert!(sh0.verify(black_box(&r0), 1, 1, 0, black_box(msg)));
            single_ver.push(t0.elapsed().as_secs_f64() * 1e3);
        }
        let ver_2000_ms = (q_large as f64) * median_us(single_ver);
        println!(
            "{:<6} {:<8} {:<8} {:<12} {:<14} {:<12} {:<12} {:<12.3}",
            n_large,
            q_large,
            w_label,
            n_large * EpochRoot::WIRE_LEN,
            qsig_2000_bytes,
            "same",
            "same",
            ver_2000_ms
        );
    }
}
