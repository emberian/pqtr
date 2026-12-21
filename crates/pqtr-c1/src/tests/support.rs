//! Shared helpers for the protocol tests.

use crate::gauss::ShakeRng;
use crate::ibe::{self, Ciphertext, IdentityKey};
use crate::params::{C1Params, Setup};
use crate::ring::Poly;
use crate::sim::Sim;
use crate::validator::Validator;

pub(crate) fn toy(n: usize, f: usize) -> Setup {
    Setup::new(C1Params::TOY_D256, n, f)
}

/// DKG and Prep for the given pools, with every validator following the protocol.
pub(crate) fn boot(setup: Setup, corrupt: &[usize], pools: &[u64], seed: &[u8]) -> Sim {
    let mut sim = Sim::new(setup, corrupt, seed);
    sim.run_dkg();
    for &p in pools {
        sim.run_prep(p);
    }
    sim
}

/// The secret that the honest validators' long-term shares encode, by interpolation. Test-only:
/// no party in the protocol can do this.
pub(crate) fn honest_trapdoor(sim: &Sim) -> (Poly, Poly) {
    let honest = sim.honest();
    let k = sim.setup.f + 1;
    let parties: Vec<usize> = honest[..k].to_vec();
    let sp_rows: Vec<&[u64]> = parties
        .iter()
        .map(|&i| sim.validators[i].sk_share().unwrap().s_prime.0.as_slice())
        .collect();
    let s_rows: Vec<&[u64]> = parties
        .iter()
        .map(|&i| sim.validators[i].sk_share().unwrap().s.0.as_slice())
        .collect();
    let s_prime = Poly(sim.shamir.interpolate_at_zero(&parties, &sp_rows).unwrap());
    let s = Poly(sim.shamir.interpolate_at_zero(&parties, &s_rows).unwrap());
    // Every other honest share lies on the same polynomials.
    for &i in &honest[k..] {
        let mut p = parties[..k - 1].to_vec();
        p.push(i);
        let rows: Vec<&[u64]> = p
            .iter()
            .map(|&j| sim.validators[j].sk_share().unwrap().s.0.as_slice())
            .collect();
        assert_eq!(sim.shamir.interpolate_at_zero(&p, &rows).unwrap(), s.0);
    }
    (s_prime, s)
}

/// `b = beta - (a s + s')` for the given secret.
pub(crate) fn expected_b(sim: &Sim, s_prime: &Poly, s: &Poly) -> Poly {
    let ring = &sim.ring;
    let mpk = sim.validators[sim.honest()[0]].mpk.clone().unwrap();
    let beta = ring.constant(ring.m.reduce_u64(sim.setup.params.beta()));
    ring.sub(&beta, &ring.add(&ring.mul(&mpk.a, s), s_prime))
}

pub(crate) fn encrypt_to(sim: &Sim, id: &[u8], msg: &[u8]) -> Ciphertext {
    let mpk = sim.validators[sim.honest()[0]].mpk.clone().unwrap();
    let mut rng = ShakeRng::from_parts(&[b"test/enc", id, msg]);
    ibe::encrypt(&sim.ring, &mpk, id, msg, b"", rng.next_bytes32())
}

pub(crate) fn decrypt_with(sim: &Sim, id: &[u8], key: &IdentityKey, ct: &Ciphertext) -> Result<Vec<u8>, ibe::C1Error> {
    let mpk = sim.validators[sim.honest()[0]].mpk.clone().unwrap();
    ibe::decrypt(&sim.ring, &mpk, sim.setup.b_z(), id, key, ct, b"")
}

pub(crate) fn key_of(v: &Validator, height: u64) -> Option<&IdentityKey> {
    v.heights.get(&height).and_then(|h| h.key.as_ref())
}

/// Every honest validator decided `height`, on the same block, and holds a valid key for it.
/// Returns the identity.
pub(crate) fn assert_released(sim: &Sim, height: u64) -> Vec<u8> {
    let honest = sim.honest();
    let id = sim.validators[honest[0]].heights[&height].id.clone();
    let reference = key_of(&sim.validators[honest[0]], height).expect("key").clone();
    for &i in &honest {
        let v = &sim.validators[i];
        assert!(v.has_decided(height), "validator {i} did not decide {height}");
        assert_eq!(v.heights[&height].id, id);
        let key = key_of(v, height).unwrap_or_else(|| panic!("validator {i} has no key for {height}"));
        assert_eq!(*key, reference, "combiners agree");
    }
    let mpk = sim.validators[honest[0]].mpk.clone().unwrap();
    ibe::key_valid(&sim.ring, &mpk, sim.setup.b_z(), &id, &reference).unwrap();
    id
}

/// No evidence held by an honest validator accuses an honest validator, and all of it verifies.
pub(crate) fn assert_no_honest_blamed(sim: &Sim) {
    for e in sim.honest_evidence() {
        assert!(sim.corrupt.contains(&e.culprit()), "honest validator {} blamed", e.culprit());
        assert!(e.verify(&sim.setup, &sim.shamir, &sim.roster), "evidence does not verify");
    }
}
