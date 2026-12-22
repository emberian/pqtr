//! Sizes and times of one C1 v2 epoch: DKG, Prep of one pool, one decided height, release.
//!
//! `cargo run --release -p pqtr-c1 --example c1v2_bench -- --n 100 --f 33 --params r4096`
//!
//! The last `f` validators are corrupt. They follow the dealing protocols; after the decision
//! `--bad-omega` of them sign an ω off the polynomial, `--bad-zeta` of them sign a shifted ζ,
//! and the others stay silent. `--combiners` validators combine from shares and the first of
//! them posts the key; everyone else checks the posted key.

use pqtr_c1::gauss::ShakeRng;
use pqtr_c1::ibe;
use pqtr_c1::msg::{SIGN_CALLS, Signed, VERIFY_CALLS, VERIFY_COMPUTED};
use pqtr_c1::params::{C1Params, Setup};
use pqtr_c1::release::{self, PostedKey, PreMsg, RelMsg, SharePoint};
use pqtr_c1::ring::Poly;
use pqtr_c1::sim::{DealingStats, Sim};
use pqtr_c1::validator::NetMsg;
use std::sync::Arc;
use std::sync::atomic::Ordering;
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

fn mib(bytes: usize) -> f64 {
    bytes as f64 / (1024.0 * 1024.0)
}

fn print_dealing(label: &str, s: &DealingStats, n: usize, threads: usize) {
    println!("{label}.dealers = {}", s.dealers);
    println!(
        "{label}.header_bytes = {} ({:.3} MiB, broadcast by each dealer)",
        s.header_bytes,
        mib(s.header_bytes)
    );
    println!(
        "{label}.envelope_bytes = {} (one dealer to one validator)",
        s.envelope_bytes
    );
    println!(
        "{label}.received_per_validator = {} ({:.2} MiB: {} headers + {} envelopes)",
        s.received_per_validator,
        mib(s.received_per_validator),
        s.dealers,
        s.dealers
    );
    println!(
        "{label}.sent_per_dealer = {} ({:.2} MiB: 1 header + {n} envelopes)",
        s.sent_per_dealer,
        mib(s.sent_per_dealer)
    );
    println!("{label}.wall_s = {:.1}", s.wall.as_secs_f64());
    println!(
        "{label}.deal_cpu_s_per_dealer ~ {:.3} (wall {:.1} s on {threads} threads)",
        s.deal_time.as_secs_f64() * (threads.min(s.dealers) as f64) / s.dealers as f64,
        s.deal_time.as_secs_f64()
    );
    println!(
        "{label}.receive_cpu_ms_per_dealer_per_validator ~ {:.3} (wall {:.1} s on {threads} threads)",
        1000.0 * s.receive_time.as_secs_f64() * (threads as f64) / (s.dealers * n) as f64,
        s.receive_time.as_secs_f64()
    );
    println!(
        "{label}.verify_cpu_s_per_validator ~ {:.2}",
        s.receive_time.as_secs_f64() * (threads as f64) / n as f64
    );
}

/// One dealer's and one receiver's work for a DKG dealing and a Prep dealing, on one thread.
fn single_party_dealing_costs(setup: &Setup) {
    use pqtr_c1::dealing::{self, DealingSpec};
    use pqtr_c1::msg::trusted_setup;
    use pqtr_c1::shamir::ShamirCtx;
    use pqtr_c1::v3s::Challenge;
    let (roster, keys) = trusted_setup(setup.n, &[7; 32]);
    let shamir = ShamirCtx::new(setup.params.q, setup.n);
    for (label, spec) in [
        ("dkg", DealingSpec::dkg(setup)),
        ("prep", DealingSpec::prep(setup, 0)),
    ] {
        let dealer = spec.dealers[0];
        let recipient = (dealer + 1) % setup.n;
        let mut rng = ShakeRng::from_parts(&[b"bench-single", label.as_bytes()]);
        let t0 = Instant::now();
        let secrets = dealing::sample_secrets(&spec, &shamir, &mut rng);
        let dealt = dealing::deal(&spec, &shamir, &keys[dealer], &secrets, None, &mut rng);
        println!(
            "op.{label}_deal_s = {:.3} (one dealer, one thread)",
            t0.elapsed().as_secs_f64()
        );
        let t0 = Instant::now();
        let reps = 5;
        for _ in 0..reps {
            let r = dealing::receive(
                &spec,
                &shamir,
                &roster,
                &keys[recipient],
                &dealt.header,
                Some(&dealt.envelopes[recipient]),
            );
            assert!(matches!(r, dealing::Received::Accepted(_)));
        }
        println!(
            "op.{label}_receive_ms = {:.2} (one validator, one dealing alone, with its challenge matrices)",
            1000.0 * t0.elapsed().as_secs_f64() / reps as f64
        );
        let t0 = Instant::now();
        for block in &spec.blocks {
            let root = [0xab; 32];
            let _ = Challenge::derive(&root, block.rows, block.dim);
        }
        println!(
            "op.{label}_challenge_expand_ms = {:.2} (part of the figure above)",
            1000.0 * t0.elapsed().as_secs_f64()
        );
    }
    let (vk, sk) = pqtr_core::sig::keygen(&[9; 32]);
    let d = pqtr_core::keccak(&[b"bench"]);
    let t0 = Instant::now();
    let sig = sk.sign(b"bench", &d);
    let sign_ms = 1000.0 * t0.elapsed().as_secs_f64();
    let t0 = Instant::now();
    for _ in 0..20 {
        assert!(vk.verify(b"bench", &d, &sig));
    }
    println!(
        "op.mldsa65_sign_ms = {sign_ms:.2}, verify_ms = {:.3}",
        1000.0 * t0.elapsed().as_secs_f64() / 20.0
    );
}

fn is_consensus(m: &NetMsg) -> bool {
    matches!(m, NetMsg::Proposal(_) | NetMsg::Vote(_))
}

fn main() {
    let n: usize = arg("--n").and_then(|v| v.parse().ok()).unwrap_or(100);
    let f: usize = arg("--f")
        .and_then(|v| v.parse().ok())
        .unwrap_or((n - 1) / 3);
    let params = match arg("--params").as_deref() {
        Some("n2000") => C1Params::P_R4096_N2000,
        Some("toy") => C1Params::TOY_D256,
        _ => C1Params::P_R4096,
    };
    let combiners: usize = arg("--combiners")
        .and_then(|v| v.parse().ok())
        .unwrap_or(3)
        .min(n - f);
    let bad_omega: usize = arg("--bad-omega")
        .and_then(|v| v.parse().ok())
        .unwrap_or(f.min(4));
    let bad_zeta: usize = arg("--bad-zeta")
        .and_then(|v| v.parse().ok())
        .unwrap_or(f.min(4));
    let setup = match Setup::try_new(params, n, f) {
        Ok(s) => s,
        Err(e) => {
            println!(
                "note: {} does not cover n = {n}, f = {f} ({e:?}); mechanics only, no security claim",
                params.name
            );
            Setup::outside_profile(params, n, f)
        }
    };
    let corrupt: Vec<usize> = (n - f..n).collect();
    println!(
        "params = {} (d = {}, q bits = {}), n = {n}, f = {f}, t = {}",
        params.name,
        params.d,
        params.q_bits,
        f + 1
    );
    println!(
        "quorum = {}, agree_min = {}, prep committee = {}, qualified minimum = {}",
        setup.quorum(),
        setup.agree_min(),
        setup.committee(1).len(),
        setup.prep_min_qualified()
    );

    let t_all = Instant::now();
    let t0 = Instant::now();
    let mut sim = Sim::new(setup, &corrupt, b"c1v2-bench");
    if let Some(t) = arg("--threads").and_then(|v| v.parse().ok()) {
        sim.threads = t;
    }
    sim.share_verdicts = flag("--share-verdicts");
    sim.verify_sample = arg("--verify-sample").and_then(|v| v.parse().ok());
    if let Some(k) = sim.verify_sample {
        println!(
            "verify_sample = {k} (validators at or above this index take shares unchecked; measurement shortcut)"
        );
    }
    single_party_dealing_costs(&setup);
    let threads = sim.threads;
    println!("threads = {threads}");
    println!("setup.keys_wall_s = {:.1}", t0.elapsed().as_secs_f64());

    // DKG.
    let dkg = sim.run_dkg();
    print_dealing("dkg", &dkg.stats, n, threads);
    let vk_bytes = 16 + 32 + params.ring_elem_bytes() + pqtr_core::sig::SIG_LEN;
    println!("dkg.vk_msg_bytes = {vk_bytes} (broadcast by each validator)");
    println!(
        "dkg.total_received_per_validator = {:.2} MiB",
        mib(dkg.stats.received_per_validator + n * vk_bytes)
    );
    drop(dkg);
    println!("elapsed_s = {:.0}", t_all.elapsed().as_secs_f64());

    // Prep of pool 1.
    let prep = sim.run_prep(1);
    print_dealing("prep", &prep.stats, n, threads);
    drop(prep);
    println!("elapsed_s = {:.0}", t_all.elapsed().as_secs_f64());

    let mpk = sim.validators[0].mpk.clone().expect("DKG finished");
    println!("mpk_bytes = {}", mpk.key.to_bytes(&params).len());

    // Consensus for height 1: every validator votes as the protocol says.
    for (i, v) in sim.validators.iter_mut().enumerate() {
        v.config.combine = i < combiners;
    }
    let t0 = Instant::now();
    sim.start_consensus(1, 1);
    sim.deliver_where(|m| is_consensus(&m.msg));
    println!(
        "consensus.wall_s = {:.1} (all {n} validators, one round)",
        t0.elapsed().as_secs_f64()
    );
    let dc = sim.validators[0].tm.decisions[&1].clone();
    println!(
        "decision_cert_bytes = {} ({} precommits)",
        dc.wire_bytes(),
        dc.precommits.len()
    );

    // Pre: honest ω; corrupt validators send `bad_omega` off-polynomial ω and nothing else.
    let t0 = Instant::now();
    let template: PreMsg = sim.validators[0].heights[&1]
        .first()
        .my_pre
        .as_ref()
        .unwrap()
        .body
        .clone();
    println!(
        "pre_msg_bytes = {} (+ {} signature)",
        template.wire_bytes(params.q_bits),
        pqtr_core::sig::SIG_LEN
    );
    sim.drop_where(|m| matches!(m.msg, NetMsg::Pre(_)) && m.from >= n - f);
    let mut rng = ShakeRng::from_parts(&[b"bench-bad"]);
    for &c in corrupt.iter().take(bad_omega) {
        let omega = Poly(
            (0..params.d)
                .map(|_| rng.next_mod_q(params.q, params.q_bits))
                .collect(),
        );
        let m = Arc::new(sim.adv_sign(
            c,
            PreMsg {
                omega,
                ..template.clone()
            },
        ));
        sim.inject_broadcast(c, NetMsg::Pre(m));
    }
    sim.deliver_where(|m| matches!(m.msg, NetMsg::Pre(_)));
    println!(
        "pre.wall_s = {:.1} (every validator certifies w)",
        t0.elapsed().as_secs_f64()
    );
    let have_w = (0..n - f)
        .filter(|&i| sim.validators[i].heights[&1].first().w.is_some())
        .count();
    println!("pre.honest_with_w = {have_w} of {}", n - f);

    // Echo: every validator that certified w signs its digest; ζ waits for n - f of them.
    let t0 = Instant::now();
    let echo = sim.validators[0].heights[&1]
        .first()
        .my_echo
        .as_ref()
        .expect("echo")
        .body
        .clone();
    println!(
        "echo_msg_bytes = {} (+ {} signature)",
        echo.wire_bytes(),
        pqtr_core::sig::SIG_LEN
    );
    sim.drop_where(|m| matches!(m.msg, NetMsg::Echo(_)) && m.from >= n - f);
    sim.deliver_where(|m| matches!(m.msg, NetMsg::Echo(_)));
    println!(
        "echo.wall_s = {:.2} (every validator checks n - f echoes)",
        t0.elapsed().as_secs_f64()
    );

    // Rel: honest ζ; corrupt validators send `bad_zeta` shifted ζ.
    let t0 = Instant::now();
    let theirs: Vec<Arc<Signed<RelMsg>>> = corrupt
        .iter()
        .filter_map(|&c| sim.validators[c].heights[&1].first().my_rel.clone())
        .collect();
    sim.drop_where(|m| matches!(m.msg, NetMsg::Rel(_)) && m.from >= n - f);
    for m in theirs.iter().take(bad_zeta) {
        let shift = |p: &Poly, rng: &mut ShakeRng| {
            Poly(
                p.0.iter()
                    .map(|&c| sim.ring.m.add(c, rng.next_mod_q(params.q, params.q_bits)))
                    .collect(),
            )
        };
        let body = RelMsg {
            z1: shift(&m.body.z1, &mut rng),
            z3: shift(&m.body.z3, &mut rng),
            ..m.body.clone()
        };
        let bad = Arc::new(sim.adv_sign(m.signer, body));
        sim.inject_broadcast(bad.signer, NetMsg::Rel(bad));
    }
    let rel_template = sim.validators[0].heights[&1]
        .first()
        .my_rel
        .as_ref()
        .unwrap()
        .body
        .clone();
    println!(
        "rel_msg_bytes = {} (+ {} signature)",
        rel_template.wire_bytes(params.q_bits),
        pqtr_core::sig::SIG_LEN
    );
    sim.deliver_where(|m| matches!(m.msg, NetMsg::Rel(_)));
    println!(
        "rel.wall_s = {:.1} ({combiners} validators combine)",
        t0.elapsed().as_secs_f64()
    );

    let id = sim.validators[0].heights[&1].id.clone();
    let key = sim.validators[0].heights[&1]
        .key
        .clone()
        .expect("combined key");
    for i in 0..combiners {
        assert_eq!(
            sim.validators[i].heights[&1].key.as_ref(),
            Some(&key),
            "combiners agree"
        );
    }
    let b_z = setup.b_z();
    let bounds = setup.key_bounds();
    ibe::key_valid(&sim.ring, &mpk, &bounds, &id, &key).expect("KeyValid");
    println!(
        "key_norm_log2 = {:.2}, b_z_log2 = {:.2}",
        sim.ring
            .norm_sq(&[&key.z_full0, &key.z1, &key.c0, &key.z3])
            .sqrt()
            .log2(),
        b_z.log2()
    );

    // One combiner posts the key; everyone else checks it.
    let posted = Arc::new(PostedKey {
        height: 1,
        id: id.clone(),
        bytes: key.to_posted_bytes(&sim.ring),
    });
    println!("posted_key_bytes = {}", posted.bytes.len());
    let t0 = Instant::now();
    for i in combiners..n {
        sim.deliver_direct(0, i, &NetMsg::Key(posted.clone()));
    }
    println!(
        "posted_key.verify_ms_per_validator = {:.2}",
        1000.0 * t0.elapsed().as_secs_f64() / (n - combiners).max(1) as f64
    );
    let with_key = (0..n - f)
        .filter(|&i| sim.validators[i].heights[&1].key.as_ref() == Some(&key))
        .count();
    println!("honest_with_key = {with_key} of {}", n - f);
    assert_eq!(with_key, n - f);

    // The chain rules: the key goes on chain as `Done(1, key)` in a later block. Applying that
    // block is one `KeyValid` and the bookkeeping of the queues.
    {
        use pqtr_c1::chain::{ChainCtx, Tx};
        use pqtr_c1::consensus::Block;
        let mut chain = sim.validators[0].chain.clone().expect("chain state");
        let attempt: Vec<(u32, u64, u64)> = chain
            .attempts(1)
            .map(|(k, a)| (k, a.pool, a.number))
            .collect();
        println!("chain.assignment_of_height_1 = {attempt:?} (attempt, pool, number)");
        let tx = Tx::Done(posted.clone());
        println!(
            "tx_done_bytes = {}",
            pqtr_c1::sim::tx_wire_bytes(&setup, &tx)
        );
        let block = Block::with_txs(2, b"bench".to_vec(), vec![tx]);
        let ctx = ChainCtx {
            ring: &sim.ring,
            shamir: &sim.shamir,
            roster: &sim.roster,
            mpk: &mpk,
        };
        let t0 = Instant::now();
        chain.apply(&ctx, &block);
        println!(
            "chain.apply_block_with_done_ms = {:.2} (done: {})",
            1000.0 * t0.elapsed().as_secs_f64(),
            chain.is_done(1)
        );
        let t0 = Instant::now();
        for h in 3..1003u64 {
            chain.apply(&ctx, &Block::new(h, Vec::new()));
        }
        println!(
            "chain.apply_empty_block_us = {:.2}",
            1e6 * t0.elapsed().as_secs_f64() / 1000.0
        );
    }

    // Evidence held by validator 0.
    let ev = &sim.validators[0].evidence;
    let mut culprits: Vec<usize> = ev.iter().map(|e| e.culprit()).collect();
    culprits.sort_unstable();
    culprits.dedup();
    println!(
        "evidence.at_validator_0 = {} items against {} validators, all corrupt: {}",
        ev.len(),
        culprits.len(),
        culprits.iter().all(|c| *c >= n - f)
    );
    let t0 = Instant::now();
    let ok = ev
        .iter()
        .take(2)
        .all(|e| e.verify(&setup, &sim.shamir, &sim.roster));
    println!(
        "evidence.verify_ms_each = {:.1} (ok: {ok})",
        1000.0 * t0.elapsed().as_secs_f64() / ev.len().min(2).max(1) as f64
    );

    // Single-validator operations.
    let pres: Vec<Arc<Signed<PreMsg>>> = sim.validators[0].heights[&1]
        .first()
        .pres
        .values()
        .cloned()
        .collect();
    let t0 = Instant::now();
    let c = release::certify(
        &setup,
        &sim.shamir,
        &sim.roster,
        &pres[0].body,
        &pres,
        &[0; 32],
    )
    .expect("w certifies");
    println!(
        "op.certify_w_ms = {:.1} ({} messages, {} off the polynomial)",
        1000.0 * t0.elapsed().as_secs_f64(),
        pres.len(),
        c.off.len()
    );
    let w = Poly(c.value);
    let rels: Vec<Arc<Signed<RelMsg>>> = sim.validators[0].heights[&1]
        .first()
        .rels
        .values()
        .cloned()
        .collect();
    let t0 = Instant::now();
    let comb = release::combine(
        &setup,
        &sim.ring,
        &sim.shamir,
        &sim.roster,
        &mpk,
        1,
        1,
        &id,
        &w,
        &rels,
        &[0; 32],
    )
    .expect("combine");
    println!(
        "op.combine_ms = {:.1} ({} messages, {} off the polynomial)",
        1000.0 * t0.elapsed().as_secs_f64(),
        rels.len(),
        comb.off.len()
    );
    let reps = 20;
    let t0 = Instant::now();
    let mut ct = ibe::encrypt_with_seed(&sim.ring, &mpk, &id, b"benchmark message", b"", [1; 32]);
    for r in 1..reps {
        ct = ibe::encrypt_with_seed(
            &sim.ring,
            &mpk,
            &id,
            b"benchmark message",
            b"",
            [r as u8; 32],
        );
    }
    println!(
        "op.encrypt_ms = {:.2}",
        1000.0 * t0.elapsed().as_secs_f64() / reps as f64
    );
    println!(
        "ciphertext_bytes = {} (KEM {} + AEAD body {})",
        ct.byte_len(),
        ct.kem_bytes.len(),
        ct.body.len()
    );
    let t0 = Instant::now();
    for _ in 0..reps {
        assert_eq!(
            ibe::decrypt(&sim.ring, &mpk, &bounds, &id, &key, &ct, b"").unwrap(),
            b"benchmark message"
        );
    }
    println!(
        "op.decrypt_ms = {:.2} (KeyValid + decode + re-encryption + AEAD)",
        1000.0 * t0.elapsed().as_secs_f64() / reps as f64
    );
    let t0 = Instant::now();
    for _ in 0..reps {
        ibe::key_valid(&sim.ring, &mpk, &bounds, &id, &key).unwrap();
    }
    println!(
        "op.key_valid_ms = {:.2}",
        1000.0 * t0.elapsed().as_secs_f64() / reps as f64
    );

    println!("net traffic (kind: broadcasts, bytes per broadcast):");
    for (kind, (count, bytes)) in &sim.net.msgs {
        println!("  {kind}: {count} x {}", bytes / count.max(&1));
    }
    let pre_b = template.wire_bytes(params.q_bits) + pqtr_core::sig::SIG_LEN + 4;
    let rel_b = rel_template.wire_bytes(params.q_bits) + pqtr_core::sig::SIG_LEN + 4;
    println!(
        "release.received_per_validator_all_shares = {:.2} MiB (omega from {n}, zeta from {n})",
        mib(n * (pre_b + rel_b))
    );
    println!(
        "release.received_per_validator_posted_key = {:.2} MiB (omega from {n}, one posted key)",
        mib(n * pre_b + posted.bytes.len())
    );
    println!(
        "signatures: {} made, {} verifications requested by validators, {} computed (memoised per message)",
        SIGN_CALLS.load(Ordering::Relaxed),
        VERIFY_CALLS.load(Ordering::Relaxed),
        VERIFY_COMPUTED.load(Ordering::Relaxed)
    );
    println!("total_wall_s = {:.0}", t_all.elapsed().as_secs_f64());
}
