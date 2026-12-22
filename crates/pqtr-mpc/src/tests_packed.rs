//! Tests of the packed key generation (`crate::packed`). Adversaries are closures over the
//! corrupt parties' traffic, as in `tests.rs`; every test that makes them deviate asserts that
//! blame, exclusion and slashing never name an honest party and that the keys that come out are
//! valid ML-KEM-768 keys.
use super::tests::*;
use super::*;
use std::collections::BTreeSet;

fn pk(n: usize, ell: usize, ell_s: usize) -> Params {
    Params::with_widths(n, ell, ell_s).unwrap()
}

#[test]
fn packed_honest_keygen_gives_valid_keys() {
    for (n, ell, ell_s, keys) in [(10, 2, 1, 2), (10, 2, 2, 3), (16, 3, 2, 3)] {
        for seeded in [false, true] {
            let p = pk(n, ell, ell_s).with_seeded_dealing(seeded);
            let rhos: Vec<[u8; 32]> = (0..keys).map(|_| random32()).collect();
            let out = p.generate_keys(&rhos, &mut Honest).unwrap();
            assert_eq!(out.report.attempts.len(), 1, "n = {n}, ell = {ell}: {:?}", out.report.attempts[0].reason);
            assert!(out.report.slashed.is_empty());
            assert_eq!(out.keys.len(), keys);
            for (key, rho) in out.keys.iter().zip(&rhos) {
                assert_eq!(&key.ek[1152..], rho);
                assert!(key.shares.iter().all(|s| s.fields().len() == 768 / ell_s), "{:?}", key.shares.iter().map(|s| s.fields().len()).collect::<Vec<_>>());
                assert!(key.shares.iter().all(|s| s.fields().iter().all(|x| x.0 < crate::field::Q)), "non-canonical share");
                assert_key_ok(p, &key.ek, &key.shares, &BTreeSet::new());
            }
        }
    }
}
