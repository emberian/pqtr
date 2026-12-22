use super::support::*;
use crate::consensus::Block;
use crate::release;

#[test]
fn c1v2_honest_end_to_end() {
    for (n, f) in [(4usize, 1usize), (7, 2)] {
        let mut sim = boot(toy(n, f), &[], &[1, 2], b"e2e");
        // Encrypt before the block exists, to the identity of a future outcome.
        sim.start_consensus(1, 2);
        let steps = sim.run(1_000_000);
        let id1 = assert_released(&sim, 1);
        let id2 = assert_released(&sim, 2);
        assert_ne!(id1, id2);
        let v0 = &sim.validators[0];
        let block: &Block = &v0.tm.decisions[&1].block;
        assert_eq!(id1, release::identity(&sim.setup, 1, &block.outcome()));
        let ct = encrypt_to(&sim, &id1, b"sealed bid");
        let key = key_of(v0, 1).unwrap();
        assert_eq!(decrypt_with(&sim, &id1, key, &ct).unwrap(), b"sealed bid");
        // The key for height 1 does not open a ciphertext for height 2.
        let ct2 = encrypt_to(&sim, &id2, b"other");
        assert!(decrypt_with(&sim, &id2, key, &ct2).is_err());
        assert!(sim.honest_evidence().is_empty());
        eprintln!(
            "n={n} f={f}: {steps} deliveries, traffic {:?}",
            sim.net.msgs
        );
    }
}

/// The honest path at the real parameter set.
#[test]
fn c1v2_honest_end_to_end_p_r4096_n10() {
    use crate::params::{C1Params, Setup};
    let t0 = std::time::Instant::now();
    let setup = Setup::outside_profile(C1Params::P_R4096, 10, 3);
    let mut sim = crate::sim::Sim::new(setup, &[], b"e2e-real");
    let dkg = sim.run_dkg();
    eprintln!("dkg: {:?}", dkg.stats);
    let prep = sim.run_prep(1);
    eprintln!("prep: {:?}", prep.stats);
    let t1 = std::time::Instant::now();
    sim.start_consensus(1, 1);
    sim.run(1_000_000);
    let id = assert_released(&sim, 1);
    let ct = encrypt_to(&sim, &id, b"real parameters");
    let key = key_of(&sim.validators[3], 1).unwrap();
    assert_eq!(
        decrypt_with(&sim, &id, key, &ct).unwrap(),
        b"real parameters"
    );
    eprintln!(
        "setup {:?}, consensus+release {:?}, traffic {:?}",
        t1 - t0,
        t1.elapsed(),
        sim.net.msgs
    );
}

#[test]
#[ignore]
fn c1v2_profile_decode() {
    use crate::gauss::ShakeRng;
    use crate::params::C1Params;
    use crate::shamir::ShamirCtx;
    let q = C1Params::P_R4096.q;
    for (n, f, bad) in [
        (302usize, 100usize, 4usize),
        (302, 100, 100),
        (2000, 666, 4),
        (2000, 666, 166),
    ] {
        let sh = ShamirCtx::new(q, n);
        let mut rng = ShakeRng::from_parts(&[b"profile"]);
        let cols = 64;
        let secret: Vec<u64> = (0..cols).map(|_| rng.next_mod_q(q, 61)).collect();
        let mut shares = sh.share(&secret, f, &mut rng);
        let m = n - f + bad;
        for i in 0..bad {
            shares[n - f + i][0] ^= 1;
        }
        let parties: Vec<usize> = (0..m).collect();
        let refs: Vec<&[u64]> = shares[..m].iter().map(|r| r.as_slice()).collect();
        let t0 = std::time::Instant::now();
        let out = sh
            .decode_interleaved(f, 2 * f + 1, &parties, &refs, &[1; 32])
            .unwrap();
        eprintln!(
            "n={n} f={f} bad={bad}: decode {:?}, off {}",
            t0.elapsed(),
            out.off.len()
        );
        let xs: Vec<u64> = parties.iter().map(|&p| sh.alphas[p]).collect();
        let ys: Vec<u64> = refs.iter().map(|r| r[0]).collect();
        let t0 = std::time::Instant::now();
        let p = sh.interpolate_poly(&xs, &ys).unwrap();
        eprintln!("   interpolate_poly {:?} (len {})", t0.elapsed(), p.len());
        let t0 = std::time::Instant::now();
        let e = sh.error_positions(&xs, &ys, f + 1).unwrap();
        eprintln!("   error_positions {:?} ({})", t0.elapsed(), e.len());
    }
}
