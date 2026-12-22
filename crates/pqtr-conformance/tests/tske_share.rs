//! Shares of a slot key: the fingerprint of a share and its verification, the key that 2f + 1
//! shares determine, and the polynomials a dealer publishes; against `dot` and `fp`
//! (TSKE_DKG.thy), `fpr` and `mask_of` (TSKE_Verify.thy), `rebuild` (TSKE_Avail.thy) and
//! `shamir_eval` (Shamir.thy) at the field of the code.
mod tske_util;
use pqtr_conformance::{Req, Rng, Runner};
use pqtr_core::keccak;
use pqtr_tske::dkg::{share_leaf, share_leaf_index};
use pqtr_tske::field::{Fp, Xof, fp_add, fp_dot, fp_sub};
use pqtr_tske::params::{CANDIDATES, FP, KN, Q, Seat};
use pqtr_tske::release::{ReleaseError, SignedRelease, interpolate, verify_share};
use pqtr_tske::ring::flat;
use pqtr_tske::shamir::{Domain, fp_interpolate, fp_poly_eval, poly_eval};
use pqtr_tske::validator::Dealing;
use std::collections::BTreeMap;

const NEEDS: &[&str] = &[
    "tk_dot",
    "tk_fpr",
    "tk_mask_of",
    "tk_fp",
    "tk_rebuild_ok",
    "tk_shamir_eval",
];

fn random(rng: &mut Rng, len: usize) -> Vec<u32> {
    (0..len).map(|_| rng.below(Q as u64) as u32).collect()
}

fn fp_of(v: &[u32]) -> Fp {
    std::array::from_fn(|a| v[a])
}

/// `rho . share + mask` and `fingerprint - rho . share` of the model, rho as FP rows.
fn model_fp(r: &mut Runner, cmd: &str, rho: &[u32], a: &[u32], b: &[u32]) -> Fp {
    let width = rho.len() / FP;
    let req = Req::new(cmd)
        .lists(rho.chunks(width).map(|row| row.to_vec()))
        .list(a)
        .list(b);
    let out = r.ints(req.as_str());
    assert_eq!(out[0], FP as i128);
    std::array::from_fn(|i| out[1 + i] as u32)
}

#[test]
fn fingerprint_algebra_agrees() {
    let Some(mut r) = Runner::start(NEEDS) else {
        return;
    };
    let mut rng = Rng::new(0x7153_1001);
    for case in 0..6 {
        let rho = random(&mut rng, FP * KN);
        let mut share = random(&mut rng, KN);
        let mask = fp_of(&random(&mut rng, FP));
        if case == 0 {
            // every entry at q - 1: the largest products
            share = vec![Q - 1; KN];
        }
        let dots = fp_dot(&rho, &share);
        for a in [0, FP - 1] {
            let row = &rho[a * KN..(a + 1) * KN];
            let model = r.ints(Req::new("tk_dot").list(row).list(&share).as_str())[0];
            assert_eq!(model, dots[a] as i128, "row {a} of case {case}");
        }
        let fingerprint = fp_add(&dots, &mask);
        assert_eq!(
            model_fp(&mut r, "tk_fpr", &rho, &share, &mask),
            fingerprint,
            "fpr, case {case}"
        );
        assert_eq!(
            model_fp(&mut r, "tk_mask_of", &rho, &fingerprint, &share),
            mask,
            "mask_of, case {case}"
        );
        assert_eq!(fp_sub(&fingerprint, &dots), mask);
    }
}

/// A generated pool: `verify_share` accepts a share exactly when the leaf built from the
/// model's mask of that share opens the seat's commitment.
#[test]
fn share_verification_agrees() {
    let Some(mut r) = Runner::start(NEEDS) else {
        return;
    };
    let (setup, keys, mut out) = tske_util::pool("share", 4, 2);
    let pp = out.pool.clone();
    let (block, cert) = (keccak(&[b"block"]), keccak(&[b"cert"]));
    let leaves = (setup.slots.len() * CANDIDATES) as u32;
    let mut rng = Rng::new(0x7153_1002);
    for slot in 0..setup.slots.len() {
        let releases: Vec<SignedRelease> = out
            .books
            .iter_mut()
            .filter_map(|b| b.release(&keys[b.seat as usize], slot, block, cert))
            .collect();
        assert_eq!(releases.len(), setup.n);
        let cand = pp.cand[slot] as usize;
        for rel in releases.iter().map(|r| &r.rel) {
            let seat = rel.seat;
            let psi = fp_poly_eval(&pp.psi[slot], setup.domain.points[seat as usize]);
            let model_accepts = |r: &mut Runner, share: &[u32]| {
                let mask = model_fp(r, "tk_mask_of", &pp.rho2[slot], &psi, share);
                let leaf = share_leaf(&setup, slot, cand, seat, share, &mask, &rel.salt);
                rel.path.index == share_leaf_index(slot, cand)
                    && rel.path.verify(&pp.share_roots[&seat], leaves, leaf)
            };
            let code = verify_share(&pp, slot, seat, &rel.share, &rel.salt, &rel.path);
            assert_eq!(code, Ok(()), "an honest share of seat {seat}");
            assert!(
                model_accepts(&mut r, &rel.share),
                "seat {seat}, slot {slot}"
            );
            // One coordinate moved: both refuse.
            let mut wrong = rel.share.clone();
            let at = rng.below(KN as u64) as usize;
            wrong[at] = (wrong[at] + 1 + rng.below(Q as u64 - 1) as u32) % Q;
            assert_eq!(
                verify_share(&pp, slot, seat, &wrong, &rel.salt, &rel.path),
                Err(ReleaseError::Share)
            );
            assert!(!model_accepts(&mut r, &wrong));
        }
    }
}

/// A generated pool: the key `interpolate` returns from 2f + 1 shares is the model's
/// `rebuild` of those shares, coordinate by coordinate. The witness (the coefficients that
/// explain the shares) comes from `fp_interpolate`.
#[test]
fn rebuilt_key_agrees() {
    let Some(mut r) = Runner::start(NEEDS) else {
        return;
    };
    let (setup, keys, mut out) = tske_util::pool("rebuild", 7, 1);
    let pp = out.pool.clone();
    assert!(
        pp.correction[0].iter().all(|&c| c == 0),
        "no dealer was named"
    );
    let (block, cert) = (keccak(&[b"block"]), keccak(&[b"cert"]));
    let releases: Vec<SignedRelease> = out
        .books
        .iter_mut()
        .filter_map(|b| b.release(&keys[b.seat as usize], 0, block, cert))
        .collect();
    let d = setup.d;
    // Two choices of 2f + 1 seats; the key does not depend on the choice.
    let mut keys_found = vec![];
    for seats in [vec![0 as Seat, 1, 2, 3, 4], vec![6, 1, 5, 3, 2]] {
        assert_eq!(seats.len(), d + 1);
        let valid: BTreeMap<Seat, &[u32]> = releases
            .iter()
            .filter(|r| seats.contains(&r.rel.seat))
            .map(|r| (r.rel.seat, r.rel.share.as_slice()))
            .collect();
        let key: Vec<u32> = flat(&interpolate(&pp, 0, &valid).expect("2f + 1 shares")).collect();
        let order: Vec<Seat> = valid.keys().copied().collect();
        let xs: Vec<u32> = order
            .iter()
            .map(|&s| setup.domain.points[s as usize])
            .collect();
        for c in (0..KN).step_by(FP) {
            let ys: Vec<Fp> = order.iter().map(|s| fp_of(&valid[s][c..c + FP])).collect();
            let coeffs = fp_interpolate(&xs, &ys);
            for a in 0..FP {
                let req = Req::new("tk_rebuild_ok")
                    .tok(d)
                    .list(&xs)
                    .list(ys.iter().map(|y| y[a]))
                    .tok(key[c + a])
                    .list(coeffs[1..].iter().map(|k| k[a]));
                assert_eq!(r.ints(req.as_str())[0], 1, "coordinate {}", c + a);
            }
        }
        // Control: another value for the key is not explained by any such coefficients.
        let ys: Vec<Fp> = order.iter().map(|s| fp_of(&valid[s][..FP])).collect();
        let coeffs = fp_interpolate(&xs, &ys);
        let req = Req::new("tk_rebuild_ok")
            .tok(d)
            .list(&xs)
            .list(ys.iter().map(|y| y[0]))
            .tok((key[0] + 1) % Q)
            .list(coeffs[1..].iter().map(|k| k[0]));
        assert_eq!(r.ints(req.as_str())[0], 0);
        keys_found.push(key);
    }
    assert_eq!(keys_found[0], keys_found[1]);
}

/// Evaluation of a sharing polynomial at the seats' points, and Lagrange at zero.
#[test]
fn sharing_polynomials_agree() {
    let Some(mut r) = Runner::start(NEEDS) else {
        return;
    };
    let mut rng = Rng::new(0x7153_1003);
    for n in [4usize, 7, 10, 33] {
        let domain = Domain::new(n);
        let d = 2 * ((n - 1) / 3);
        let coeffs = random(&mut rng, d + 1);
        let mut buf = vec![0u32; domain.size];
        domain.eval_all(&coeffs, &mut buf);
        for j in 0..n {
            let req = Req::new("tk_shamir_eval")
                .tok(coeffs[0])
                .list(&coeffs[1..])
                .tok(domain.points[j]);
            let model = r.ints(req.as_str())[0] as u32;
            assert_eq!(model, buf[j], "seat {j} of {n}");
            assert_eq!(model, poly_eval(&coeffs, domain.points[j]));
        }
        // d + 1 seats in a random order: the Lagrange combination is the secret, and the
        // model accepts it with the polynomial's own coefficients as the witness.
        let seats: Vec<Seat> = rng
            .subset(n, d + 1)
            .into_iter()
            .map(|s| s as Seat)
            .collect();
        let lambda = domain.lagrange_at_zero(&seats);
        let shares: Vec<u32> = seats.iter().map(|&s| buf[s as usize]).collect();
        let secret = lambda
            .iter()
            .zip(&shares)
            .fold(0u64, |acc, (&l, &y)| (acc + l as u64 * y as u64) % Q as u64)
            as u32;
        let xs: Vec<u32> = seats.iter().map(|&s| domain.points[s as usize]).collect();
        let req = |s: u32| {
            Req::new("tk_rebuild_ok")
                .tok(d)
                .list(&xs)
                .list(&shares)
                .tok(s)
                .list(&coeffs[1..])
        };
        assert_eq!(r.ints(req(secret).as_str())[0], 1, "n = {n}");
        assert_eq!(secret, coeffs[0]);
        // Controls: a wrong secret, and a seat listed twice (the points are then not distinct).
        assert_eq!(r.ints(req((secret + 1) % Q).as_str())[0], 0);
        let mut twice = xs.clone();
        twice[1] = twice[0];
        let req = Req::new("tk_rebuild_ok")
            .tok(d)
            .list(&twice)
            .list(&shares)
            .tok(secret)
            .list(&coeffs[1..]);
        assert_eq!(r.ints(req.as_str())[0], 0);
    }
}

/// A dealer's published polynomial under a functional on all its coordinates
/// (`Dealing::combine`): its coefficients are the model's `fp` of the secrets and of the
/// coefficient vectors of the dealing.
#[test]
fn published_polynomial_agrees() {
    let Some(mut r) = Runner::start(NEEDS) else {
        return;
    };
    // One slot and one projection pass: 2320 coordinates, the size the model is exported at.
    let (setup, _) = tske_util::setup("fp", 4, 1, 1);
    let coords = setup.coords();
    assert_eq!(coords, 2320);
    let w = setup.d + 1;
    let dealing = Dealing::generate(&setup, 2, &mut Xof::new(&[b"conformance-dealing"]));
    let coef = dealing.conformance_coef();
    assert_eq!(coef.len(), coords * w);
    let column = |l: usize| -> Vec<u32> { (0..coords).map(|c| coef[c * w + l]).collect() };
    let mut rng = Rng::new(0x7153_1004);
    let weights = random(&mut rng, FP * coords);
    let code = dealing.combine(&setup, &weights);
    assert_eq!(code.len(), w);
    for a in [0, 5] {
        let req = Req::new("tk_fp")
            .list(&weights[a * coords..(a + 1) * coords])
            .list(column(0))
            .lists((1..w).map(column));
        let model = r.ints(req.as_str());
        assert_eq!(model[0], w as i128);
        let code_row: Vec<i128> = code.iter().map(|f| f[a] as i128).collect();
        assert_eq!(&model[1..], &code_row[..], "row {a}");
        // Control: the weights of another row give other coefficients.
        let other = Req::new("tk_fp")
            .list(&weights[(a + 1) * coords..(a + 2) * coords])
            .list(column(0))
            .lists((1..w).map(column));
        assert_ne!(&r.ints(other.as_str())[1..], &code_row[..]);
    }
}
