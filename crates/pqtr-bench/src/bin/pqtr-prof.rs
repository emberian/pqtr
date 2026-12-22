//! One expensive operation in a loop, for a sampling profiler and for sizes
//! too slow for Criterion. Prints CPU seconds per call.
//!
//! `cargo run --profile bench -p pqtr-bench --bin pqtr-prof -- <op> [--n N] [--secs S] [--params r4096|n2000]`
//!
//! Operations: `c1-prep-deal`, `c1-dkg-deal`, `c1-prep-receive`, `c1-dkg-receive`,
//! `c1-challenge`, `c1-v3s`, `c1-prep-pool`, `c1-dkg-pool`, `mpc-generate`, `tske-dkg`,
//! `tske-dealer`.
//!
//! `c1-prep-pool [--dealers K] [--threads 1,4,12] [--gen-threads T]`: one validator's check
//! of every dealing of a session, in wall and CPU seconds for each thread count.
use pqtr_bench::{cpu_secs, prefer_fast_cores};
use pqtr_c1::dealing::{self, DealingSpec, Received};
use pqtr_c1::gauss::ShakeRng;
use pqtr_c1::msg::trusted_setup;
use pqtr_c1::params::{C1Params, Setup};
use pqtr_c1::shamir::ShamirCtx;
use pqtr_c1::v3s::{Challenge, ChallengeInput};
use std::time::Instant;

fn arg(name: &str) -> Option<String> {
    let args: Vec<String> = std::env::args().collect();
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1).cloned())
}

/// Call `f` until `secs` of wall time have passed, at least once.
fn repeat(label: &str, secs: f64, mut f: impl FnMut(u64)) {
    let start = Instant::now();
    let (mut calls, mut cpu) = (0u64, 0.0);
    while calls == 0 || start.elapsed().as_secs_f64() < secs {
        cpu += cpu_secs(|| f(calls)).1;
        calls += 1;
    }
    println!(
        "{label}: {:.6} CPU-s per call over {calls} calls",
        cpu / calls as f64
    );
}

fn c1(op: &str, n: usize, secs: f64) {
    let params = match arg("--params").as_deref() {
        Some("n2000") => C1Params::P_R4096_N2000,
        _ => C1Params::P_R4096,
    };
    let f = (n - 1) / 3;
    let setup =
        Setup::try_new(params, n, f).unwrap_or_else(|_| Setup::outside_profile(params, n, f));
    let spec = if op.contains("dkg") {
        DealingSpec::dkg(&setup)
    } else {
        DealingSpec::prep(&setup, 0)
    };
    if op == "c1-challenge" {
        repeat(&format!("{op} {} n={n}", params.name), secs, |i| {
            for (b, block) in spec.blocks.iter().enumerate() {
                let mut root = [0u8; 32];
                root[..8].copy_from_slice(&i.to_le_bytes());
                std::hint::black_box(Challenge::derive(&ChallengeInput {
                    session: &spec.session,
                    block: b as u8,
                    dealer: 1,
                    root: &root,
                    rows: block.rows,
                    dim: block.dim,
                }));
            }
        });
        return;
    }
    let (roster, keys) = trusted_setup(n, &[7; 32]);
    let sh = ShamirCtx::new(params.q, n);
    let dealer = spec.dealers[0];
    let recipient = (dealer + 1) % n;
    let mut rng = ShakeRng::from_parts(&[b"prof", op.as_bytes()]);
    let (secrets, t) = cpu_secs(|| dealing::sample_secrets(&spec, &sh, &mut rng));
    println!("{op} {} n={n}: sample secrets {t:.3} CPU-s", params.name);
    if op.ends_with("-deal") {
        repeat(&format!("{op} {} n={n}", params.name), secs, |_| {
            std::hint::black_box(dealing::deal(
                &spec,
                &sh,
                &keys[dealer],
                &secrets,
                None,
                [0; 32],
                &mut rng,
            ));
        });
    } else {
        let dealt = dealing::deal(&spec, &sh, &keys[dealer], &secrets, None, [0; 32], &mut rng);
        repeat(
            &format!("{op} {} n={n} (one dealing alone, with its challenges)", params.name),
            secs,
            |_| {
                let got = dealing::receive(
                    &spec,
                    &sh,
                    &roster,
                    &keys[recipient],
                    &dealt.header,
                    Some(&dealt.envelopes[recipient]),
                );
                assert!(matches!(got, Received::Accepted(_)));
            },
        );
    }
}

/// One validator's check of the dealings of a session: the `--dealers` first dealers of the
/// committee (default: all of it), each with its own secrets and proof.
fn c1_pool(op: &str, n: usize) {
    use pqtr_c1::dealing::{DealHeader, Envelope, Incoming};
    use pqtr_c1::msg::Signed;
    use pqtr_c1::par;
    let params = match arg("--params").as_deref() {
        Some("n2000") => C1Params::P_R4096_N2000,
        _ => C1Params::P_R4096,
    };
    let f = (n - 1) / 3;
    let setup =
        Setup::try_new(params, n, f).unwrap_or_else(|_| Setup::outside_profile(params, n, f));
    let spec = if op.contains("dkg") {
        DealingSpec::dkg(&setup)
    } else {
        DealingSpec::prep(&setup, 0)
    };
    let count = arg("--dealers")
        .and_then(|v| v.parse().ok())
        .unwrap_or(spec.dealers.len())
        .min(spec.dealers.len());
    let gen_threads: usize = arg("--gen-threads")
        .and_then(|v| v.parse().ok())
        .unwrap_or(4);
    let thread_counts: Vec<usize> = match arg("--threads") {
        Some(list) => list.split(',').filter_map(|t| t.parse().ok()).collect(),
        None => vec![1, par::available_threads()],
    };
    let start = Instant::now();
    let (roster, keys) = trusted_setup(n, &[7; 32]);
    let sh = ShamirCtx::new(params.q, n);
    println!("{op}: setup for n={n} in {:.1} s", start.elapsed().as_secs_f64());
    let recipient = n / 2;
    // The header and the recipient's envelope of each dealer; the rest of a dealing is
    // dropped as soon as it is made.
    let start = Instant::now();
    let mut made: Vec<(Signed<DealHeader>, Envelope)> =
        par::map_chunks(&spec.dealers[..count], 1, gen_threads, |dealer| {
            let dealer = dealer[0];
            let mut rng = ShakeRng::from_parts(&[b"prof-pool", &(dealer as u32).to_le_bytes()]);
            let secrets = dealing::sample_secrets(&spec, &sh, &mut rng);
            let dealt = dealing::deal(&spec, &sh, &keys[dealer], &secrets, None, [0; 32], &mut rng);
            vec![(dealt.header, dealt.envelopes[recipient].clone())]
        });
    println!(
        "{op} {} n={n}: {count} dealings made in {:.1} s wall on {gen_threads} threads",
        params.name,
        start.elapsed().as_secs_f64()
    );
    let mut first: Option<pqtr_core::Hash> = None;
    for threads in thread_counts {
        // A message keeps the verdict on its signature; rebuilt, it is verified again.
        made = made
            .into_iter()
            .map(|(h, e)| {
                let Signed { body, signer, sig, .. } = h;
                (Signed::from_parts(body, signer, sig), e)
            })
            .collect();
        let incoming: Vec<Incoming> = made.iter().map(|(h, e)| (h, Some(e))).collect();
        let start = Instant::now();
        let (received, cpu) = cpu_secs(|| {
            dealing::receive_many(&spec, &sh, &roster, &keys[recipient], &incoming, threads)
        });
        let wall = start.elapsed().as_secs_f64();
        let mut digest = [0u8; 32];
        for r in &received {
            let Received::Accepted(shares) = r else {
                panic!("an honest dealing was not accepted");
            };
            for block in shares {
                let bytes: Vec<u8> = block.iter().flat_map(|v| v.to_le_bytes()).collect();
                digest = pqtr_core::keccak(&[&digest, &bytes]);
            }
        }
        assert_eq!(*first.get_or_insert(digest), digest, "same shares for every thread count");
        println!(
            "{op} {} n={n} dealings={count} threads={threads}: {wall:.3} s wall, {cpu:.3} CPU-s, {:.3} ms CPU per dealing",
            params.name,
            1e3 * cpu / count as f64
        );
    }
}

/// One V3S block at the Prep shape, without keys or envelopes: the prover and the check of
/// one share (with its challenge matrix). `--dim D` (default 2d).
fn c1_v3s(n: usize, secs: f64) {
    use pqtr_c1::gauss::GaussianSampler;
    use pqtr_c1::v3s::{self, SessionId, SessionKind, V3sSpec};
    let params = match arg("--params").as_deref() {
        Some("n2000") => C1Params::P_R4096_N2000,
        _ => C1Params::P_R4096,
    };
    let f = (n - 1) / 3;
    let setup =
        Setup::try_new(params, n, f).unwrap_or_else(|_| Setup::outside_profile(params, n, f));
    let dim: usize = arg("--dim")
        .and_then(|v| v.parse().ok())
        .unwrap_or(2 * params.d);
    let sh = ShamirCtx::new(params.q, n);
    let spec = V3sSpec {
        rows: 384,
        dim,
        sigma_deal: params.sigma_p_deal,
        degree: setup.degree(),
    };
    let session = SessionId {
        kind: SessionKind::Prep,
        chain: 1,
        epoch: 1,
        pool: 0,
    };
    let mut rng = ShakeRng::from_parts(&[b"prof-v3s"]);
    let secret = GaussianSampler::new(spec.sigma_deal).sample_vec_mod_q(sh.m, dim, &mut rng);
    let y = GaussianSampler::new(v3s::sigma_y(spec.rows, dim, spec.sigma_deal))
        .sample_vec_mod_q(sh.m, spec.rows, &mut rng);
    let label = format!("{} n={n} degree={} dim={dim}", params.name, spec.degree);
    let party = n / 2;
    let mut pair = None;
    repeat(&format!("c1-v3s deal {label}"), secs, |_| {
        let mut r = ShakeRng::from_parts(&[b"prof-v3s-rng"]);
        pair = Some(v3s::deal_with_blinding(
            &spec, &sh, &session, 0, 1, &secret, &y, &mut r,
        ));
    });
    let (proof, openings) = pair.expect("a dealing");
    repeat(
        &format!("c1-v3s verify-share {label}"),
        secs.min(3.0),
        |_| {
            v3s::verify_share(&spec, &sh, &session, 0, 1, party, &proof, &openings[party])
                .expect("valid");
        },
    );
}

fn mpc(n: usize, secs: f64) {
    let keys: usize = arg("--keys").and_then(|v| v.parse().ok()).unwrap_or(1);
    let p = pqtr_mpc::Params::new(n).expect("4 <= n <= 3328");
    let rhos = vec![[7u8; 32]; keys];
    repeat(
        &format!("mpc-generate n={n} keys={keys} (whole network)"),
        secs,
        |_| {
            std::hint::black_box(
                p.generate_keys(&rhos, &mut pqtr_mpc::Honest)
                    .expect("honest run"),
            );
        },
    );
}

#[cfg(feature = "tske")]
fn tske(op: &str, n: usize, secs: f64) {
    use pqtr_core::{Slot, keccak};
    use pqtr_tske::field::Xof;
    use pqtr_tske::params::Setup;
    use pqtr_tske::sim::{Silent, roster, run_dkg};
    use pqtr_tske::validator::{Dealing, Validator};
    use std::sync::Arc;
    let slots: u64 = arg("--slots").and_then(|v| v.parse().ok()).unwrap_or(2);
    let (vks, keys) = roster(b"prof", n);
    let slot_list: Vec<Slot> = (0..slots)
        .map(|r| Slot {
            chain_id: 1,
            epoch: 1,
            round: 1 + r,
            outcome: 0,
        })
        .collect();
    let setup =
        Arc::new(Setup::new(1, 1, 0, vks, (0..n as u16).collect(), slot_list).expect("setup"));
    if op == "tske-dealer" {
        repeat(
            &format!("tske-dealer n={n} slots={slots} (generate + deal + n openings)"),
            secs,
            |i| {
                let d = Dealing::generate(&setup, 0, &mut Xof::new(&[b"prof", &i.to_le_bytes()]));
                std::hint::black_box(d.deal(&setup, 0, &keccak(&[b"seed1"])));
                for to in 0..n as u16 {
                    std::hint::black_box(d.opening(&setup, 0, to));
                }
            },
        );
        return;
    }
    repeat(
        &format!("tske-dkg n={n} slots={slots} (whole network, all cores)"),
        secs,
        |_| {
            let honest: Vec<Validator> = (0..n)
                .map(|i| Validator::new(setup.clone(), i as u16, keys[i].clone(), [i as u8; 32]))
                .collect();
            std::hint::black_box(
                run_dkg(&setup, honest, &mut Silent, ([1; 32], [2; 32], [3; 32])).expect("honest run"),
            );
        },
    );
}

fn main() {
    prefer_fast_cores();
    let op = std::env::args().nth(1).expect("operation");
    let n: usize = arg("--n").and_then(|v| v.parse().ok()).unwrap_or(100);
    let secs: f64 = arg("--secs").and_then(|v| v.parse().ok()).unwrap_or(10.0);
    println!("pid {}", std::process::id());
    match op.as_str() {
        "mpc-generate" => mpc(n, secs),
        #[cfg(feature = "tske")]
        "tske-dkg" | "tske-dealer" => tske(&op, n, secs),
        "c1-v3s" => c1_v3s(n, secs),
        "c1-prep-pool" | "c1-dkg-pool" => c1_pool(&op, n),
        _ if op.starts_with("c1-") => c1(&op, n, secs),
        _ => panic!("unknown operation {op}"),
    }
}
