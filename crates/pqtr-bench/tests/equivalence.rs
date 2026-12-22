//! The shared kernels of `pqtr-arith` against the crate-local code they are
//! to replace: equal outputs, value for value, on random and extreme inputs.
use pqtr_arith::ternary::{self, Accumulator};
use pqtr_arith::zq62::{Factor, Fft62, Ntt62, Zq62};
use pqtr_bench::Rng;
use pqtr_c1::field::ModCtx;
use pqtr_c1::gauss::ShakeRng;
use pqtr_c1::params::C1Params;
use pqtr_c1::ring::{NttPoly, Poly, RingCtx, primitive_root_of_unity};
use pqtr_c1::shamir::ShamirCtx;
use pqtr_c1::v3s::{Challenge, ChallengeInput, SessionId, SessionKind, V3sOpening, V3sProof};
use pqtr_core::keccak;

const PROFILES: [C1Params; 3] = [
    C1Params::TOY_D256,
    C1Params::P_R4096,
    C1Params::P_R4096_N2000,
];

/// Random reduced values with the extremes mixed in.
fn elements(rng: &mut Rng, q: u64, len: usize) -> Vec<u64> {
    (0..len)
        .map(|i| match i % 11 {
            0 => q - 1,
            1 => 0,
            2 => 1,
            _ => rng.below(q),
        })
        .collect()
}

#[test]
fn field_operations_match_c1() {
    let mut rng = Rng(1);
    for p in PROFILES {
        let (m, zq) = (ModCtx::new(p.q), Zq62::new(p.q));
        let a = elements(&mut rng, p.q, 5000);
        let b = elements(&mut rng, p.q, 5000);
        for (&x, &y) in a.iter().zip(b.iter().rev()) {
            assert_eq!(zq.mul(x, y), m.mul(x, y));
            assert_eq!(zq.mul_fixed(zq.factor(x), y), m.mul(x, y));
            assert_eq!(zq.add(x, y), m.add(x, y));
            assert_eq!(zq.sub(x, y), m.sub(x, y));
            let wide = x as u128 * y as u128;
            assert_eq!(zq.reduce_wide(wide), m.reduce_u128(wide));
        }
    }
}

#[test]
fn negacyclic_transform_matches_c1() {
    let mut rng = Rng(2);
    for p in PROFILES {
        let ring = RingCtx::new(p);
        let psi = primitive_root_of_unity(ring.m, 2 * p.d as u64);
        let ntt = Ntt62::new(p.q, p.d, psi);
        let mut inputs = vec![vec![0u64; p.d], vec![p.q - 1; p.d]];
        for _ in 0..6 {
            inputs.push(elements(&mut rng, p.q, p.d));
        }
        for input in inputs {
            let mut fwd = input.clone();
            ntt.forward(&mut fwd);
            assert_eq!(fwd, ring.ntt(&Poly(input.clone())).0, "{} forward", p.name);
            let mut inv = input.clone();
            ntt.inverse(&mut inv);
            assert_eq!(inv, ring.inv_ntt(&NttPoly(input)).0, "{} inverse", p.name);
        }
    }
}

#[test]
fn share_evaluation_matches_c1() {
    let mut rng = Rng(3);
    for (p, n, degree) in [
        (C1Params::TOY_D256, 4usize, 1usize),
        (C1Params::P_R4096, 10, 3),
        (C1Params::P_R4096, 100, 33),
        (C1Params::P_R4096, 100, 66),
        (C1Params::P_R4096_N2000, 2000, 666),
    ] {
        let sh = ShamirCtx::new(p.q, n);
        let n_fft = (n + 1).next_power_of_two().max(4);
        // Party i holds the value at omega^(i + 1).
        let fft = Fft62::new(p.q, n_fft, sh.alphas[0]);
        let secrets = elements(&mut rng, p.q, 5);
        let mut stream = ShakeRng::from_parts(&[b"equivalence/share", &(n as u32).to_le_bytes()]);
        let (shares, high) = sh.share_with_coeffs(&secrets, degree, &mut stream);
        for (c, &secret) in secrets.iter().enumerate() {
            let mut buf = vec![0u64; n_fft];
            buf[0] = secret;
            for j in 0..degree {
                buf[j + 1] = high[j][c];
            }
            fft.evaluate(&mut buf);
            for party in 0..n {
                assert_eq!(buf[party + 1], shares[party][c], "n = {n}, party {party}");
            }
        }
    }
}

/// The digest `Challenge::derive` expands, rebuilt from its public inputs.
fn challenge_key(input: &ChallengeInput) -> [u8; 32] {
    keccak(&[
        b"c1v2/H_R",
        input.session.domain(),
        &input.session.bytes(),
        &[input.block],
        &(input.dealer as u32).to_le_bytes(),
        &(input.rows as u32).to_le_bytes(),
        &(input.dim as u32).to_le_bytes(),
        input.root,
    ])
}

fn expand(input: &ChallengeInput) -> Vec<i8> {
    let mut stream = ShakeRng::from_parts(&[b"c1v2/H_R/expand", &challenge_key(input)]);
    let mut mat = vec![0i8; input.rows * input.dim];
    let mut packed = vec![0u8; input.dim.div_ceil(4)];
    for row in mat.chunks_exact_mut(input.dim) {
        stream.fill_bytes(&mut packed);
        ternary::unpack_row(&packed, row);
    }
    mat
}

#[test]
fn challenge_expansion_and_projection_match_c1() {
    let mut rng = Rng(4);
    let session = SessionId {
        kind: SessionKind::Prep,
        chain: 3,
        epoch: 5,
        pool: 7,
    };
    for (p, rows, dim) in [
        (C1Params::TOY_D256, 384usize, 512usize),
        (C1Params::P_R4096, 384, 4096),
        (C1Params::P_R4096_N2000, 384, 8192),
        (C1Params::P_R4096, 5, 1001),
    ] {
        let (m, zq) = (ModCtx::new(p.q), Zq62::new(p.q));
        let root: [u8; 32] = rng.bytes();
        let input = ChallengeInput {
            session: &session,
            block: 1,
            dealer: 77,
            root: &root,
            rows,
            dim,
        };
        let theirs = Challenge::derive(&input);
        let ours = expand(&input);
        for j in 0..rows {
            assert_eq!(theirs.row(j), &ours[j * dim..(j + 1) * dim], "row {j}");
        }
        for x in [
            vec![0u64; dim],
            vec![p.q - 1; dim],
            elements(&mut rng, p.q, dim),
            elements(&mut rng, p.q, dim),
        ] {
            assert_eq!(
                ternary::apply(zq, &ours, dim, &x),
                theirs.apply_mod_q(m, &x),
                "{} {rows}x{dim}",
                p.name
            );
        }
        // Many vectors at once: one column of the matrix at a time.
        let width = 9;
        let coeffs: Vec<Vec<u64>> = (0..dim).map(|_| elements(&mut rng, p.q, width)).collect();
        let mut acc = Accumulator::new(zq, rows, width);
        for (c, vals) in coeffs.iter().enumerate() {
            acc.feed((0..rows).map(|j| ours[j * dim + c]), vals);
        }
        for k in 0..width {
            let x: Vec<u64> = coeffs.iter().map(|v| v[k]).collect();
            let want = theirs.apply_mod_q(m, &x);
            for j in 0..rows {
                assert_eq!(acc.row(j)[k], want[j]);
            }
        }
    }
}

#[test]
fn evaluation_by_power_table_matches_horner() {
    let mut rng = Rng(5);
    for (p, n) in [
        (C1Params::P_R4096, 100usize),
        (C1Params::P_R4096_N2000, 2000),
    ] {
        let sh = ShamirCtx::new(p.q, n);
        let zq = Zq62::new(p.q);
        for len in [1usize, 2, 34, 667] {
            let coeffs = elements(&mut rng, p.q, len);
            for party in [0, n / 2, n - 1] {
                let alpha = sh.alphas[party];
                let mut powers: Vec<Factor> = Vec::with_capacity(len);
                let mut cur = 1u64;
                for _ in 0..len {
                    powers.push(zq.factor(cur));
                    cur = zq.mul(cur, alpha);
                }
                assert_eq!(zq.dot_fixed(&powers, &coeffs), sh.eval_poly(&coeffs, alpha));
            }
        }
    }
}

#[test]
fn v3s_prover_and_check_match_c1() {
    use pqtr_bench::fast_v3s;
    use pqtr_c1::gauss::GaussianSampler;
    use pqtr_c1::v3s::{self, V3sSpec};
    let mut rng = Rng(6);
    for (p, n, degree, dim) in [
        (C1Params::TOY_D256, 7usize, 2usize, 512usize),
        (C1Params::P_R4096, 40, 13, 300),
        (C1Params::P_R4096_N2000, 130, 43, 2 * 4096),
    ] {
        let sh = ShamirCtx::new(p.q, n);
        let domain = fast_v3s::share_domain(&sh);
        let spec = V3sSpec {
            rows: 384,
            dim,
            sigma_deal: 1000.0,
            degree,
        };
        let session = SessionId {
            kind: SessionKind::Dkg,
            chain: 1,
            epoch: 2,
            pool: 0,
        };
        let (block, dealer) = (1u8, n - 1);
        let secret = GaussianSampler::new(spec.sigma_deal).sample_vec_mod_q(
            sh.m,
            dim,
            &mut ShakeRng::from_parts(&[b"eq/secret"]),
        );
        // Any blinding vector: the equality does not depend on the norm check.
        let y = elements(&mut rng, p.q, spec.rows);
        let seed: [u8; 32] = rng.bytes();
        let (proof, openings) = v3s::deal_with_blinding(
            &spec,
            &sh,
            &session,
            block,
            dealer,
            &secret,
            &y,
            &mut ShakeRng::from_parts(&[b"eq/deal", &seed]),
        );
        let mut stream = ShakeRng::from_parts(&[b"eq/deal", &seed]);
        let (fast_proof, fast_openings) = fast_v3s::deal_with_blinding(
            &spec,
            &sh,
            &domain,
            &session,
            block,
            dealer,
            &secret,
            &y,
            &mut stream,
        );
        assert_eq!(fast_proof, proof, "{} n = {n}", p.name);
        assert_eq!(fast_openings, openings);
        // The two dealers leave the stream at the same place.
        let mut reference = ShakeRng::from_parts(&[b"eq/deal", &seed]);
        v3s::deal_with_blinding(
            &spec,
            &sh,
            &session,
            block,
            dealer,
            &secret,
            &y,
            &mut reference,
        );
        assert_eq!(stream.next_u64(), reference.next_u64());
        for party in [0, n / 2, n - 1] {
            let good = &openings[party];
            let check = |proof: &V3sProof, o: &V3sOpening| {
                let theirs =
                    v3s::verify_share(&spec, &sh, &session, block, dealer, party, proof, o);
                let ours =
                    fast_v3s::verify_share(&spec, &sh, &session, block, dealer, party, proof, o);
                assert_eq!(ours, theirs);
                theirs
            };
            assert_eq!(check(&proof, good), Ok(()));
            // One wrong share coordinate, one wrong blinding share, one wrong projection
            // coefficient, a wrong salt, a wrong root, an unreduced value: same verdicts.
            let mut bad = good.clone();
            bad.x_share[dim / 3] = (bad.x_share[dim / 3] + 1) % p.q;
            assert!(check(&proof, &bad).is_err());
            let mut bad = good.clone();
            bad.y_share[5] = (bad.y_share[5] + p.q - 1) % p.q;
            assert!(check(&proof, &bad).is_err());
            let mut bad = good.clone();
            bad.salt[0] ^= 1;
            assert!(check(&proof, &bad).is_err());
            let mut bad = good.clone();
            bad.x_share[0] = p.q;
            assert!(check(&proof, &bad).is_err());
            let mut bad_proof = proof.clone();
            let last = bad_proof.v_coeffs.len() - 1;
            bad_proof.v_coeffs[last] = (bad_proof.v_coeffs[last] + 1) % p.q;
            assert!(check(&bad_proof, good).is_err());
            let mut bad_proof = proof.clone();
            bad_proof.root[3] ^= 4;
            assert!(check(&bad_proof, good).is_err());
        }
    }
}

/// `Zq32` at GF(3329): ML-KEM's seven-layer transform, sharing by Horner at
/// many points, and dot products, against pqtr-mpc.
#[test]
fn small_field_kernels_match_mpc() {
    use pqtr_arith::zq32::{Ntt32, Zq32};
    use pqtr_mpc::field::F;
    let mut rng = Rng(7);
    let q = 3329u32;
    let zq = Zq32::new(q);
    let ntt = Ntt32::new(q, 256, 7, 17);
    let mut inputs = vec![vec![0u32; 256], vec![q - 1; 256]];
    for _ in 0..50 {
        inputs.push(
            elements(&mut rng, q as u64, 256)
                .into_iter()
                .map(|v| v as u32)
                .collect(),
        );
    }
    let to_f = |v: &[u32]| v.iter().map(|&x| F(x as u16)).collect::<Vec<F>>();
    for a in &inputs {
        let mut want = to_f(a);
        pqtr_mpc::ring::ntt(&mut want);
        let mut got = a.clone();
        ntt.forward(&mut got);
        assert_eq!(to_f(&got), want);
        pqtr_mpc::ring::inverse(&mut want);
        ntt.inverse(&mut got);
        assert_eq!(to_f(&got), want);
        assert_eq!(&got, a);
    }
    for n in [4usize, 16, 100, 2000] {
        let points: Vec<F> = (1..=n as u16).map(F).collect();
        let factors: Vec<_> = points.iter().map(|x| zq.factor(x.0 as u32)).collect();
        for degree in [1usize, 5, 33, 666] {
            let coeffs: Vec<u32> = elements(&mut rng, q as u64, degree + 1)
                .into_iter()
                .map(|v| v as u32)
                .collect();
            let want =
                pqtr_mpc::sharing::shamir_shares(F(coeffs[0] as u16), &to_f(&coeffs[1..]), &points);
            // Highest coefficient first; the secret last.
            let mut acc = vec![0u32; n];
            for &c in coeffs.iter().rev() {
                zq.horner_step(&mut acc, &factors, c);
            }
            assert_eq!(to_f(&acc), want, "n {n} degree {degree}");
            let weights: Vec<_> = acc.iter().map(|&w| zq.factor(w)).collect();
            let values: Vec<u32> = points.iter().map(|x| x.0 as u32).collect();
            assert_eq!(
                F(zq.dot_fixed(&weights, &values) as u16),
                pqtr_mpc::sharing::dot(&acc_f(&acc), &points)
            );
        }
    }
    fn acc_f(v: &[u32]) -> Vec<F> {
        v.iter().map(|&x| F(x as u16)).collect()
    }
}

/// `Zq32` at q = 737281: the ring transform, products in the transform
/// domain, and evaluation on the share domain, against pqtr-tske.
#[cfg(feature = "tske")]
#[test]
fn small_field_kernels_match_tske() {
    use pqtr_arith::zq32::{Fft32, Ntt32, Zq32};
    use pqtr_tske::field::{mul, root_of_unity};
    use pqtr_tske::params::{N, Q};
    use pqtr_tske::shamir::Domain;
    let mut rng = Rng(8);
    let zq = Zq32::new(Q);
    let ntt = Ntt32::new(Q, N, N.trailing_zeros(), root_of_unity(2 * N as u64));
    let mut inputs = vec![vec![0u32; N], vec![Q - 1; N]];
    for _ in 0..50 {
        inputs.push(
            elements(&mut rng, Q as u64, N)
                .into_iter()
                .map(|v| v as u32)
                .collect(),
        );
    }
    for (a, b) in inputs.iter().zip(inputs.iter().rev()) {
        let mut want: [u32; N] = a.as_slice().try_into().unwrap();
        pqtr_tske::ring::ntt(&mut want);
        let mut got = a.clone();
        ntt.forward(&mut got);
        assert_eq!(got, want);
        let mut prod = got.clone();
        zq.mul_lanes(&mut prod, b);
        let want_prod: Vec<u32> = got.iter().zip(b).map(|(&x, &y)| mul(x, y)).collect();
        assert_eq!(prod, want_prod);
        pqtr_tske::ring::intt(&mut want);
        ntt.inverse(&mut got);
        assert_eq!(got, want);
        assert_eq!(&got, a);
    }
    for n in [3usize, 16, 100, 2000] {
        let domain = Domain::new(n);
        let fft = Fft32::new(Q, domain.size, root_of_unity(domain.size as u64));
        for degree in [0usize, 1, 33, 666].map(|d| d.min(domain.size - 1)) {
            let coeffs: Vec<u32> = elements(&mut rng, Q as u64, degree + 1)
                .into_iter()
                .map(|v| v as u32)
                .collect();
            let mut want = vec![0u32; domain.size];
            domain.eval_all(&coeffs, &mut want);
            let mut got = vec![0u32; domain.size];
            got[..coeffs.len()].copy_from_slice(&coeffs);
            fft.evaluate(&mut got);
            assert_eq!(got, want, "n {n} degree {degree}");
        }
    }
}
