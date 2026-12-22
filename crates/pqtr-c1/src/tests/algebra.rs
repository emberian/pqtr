use crate::dealing::DealingSpec;
use crate::gauss::{GaussianSampler, NarrowCdt, ShakeRng};
use crate::ibe::{self, MasterPubKey, Mpk};
use crate::params::{C1Params, Setup};
use crate::ring::{Poly, RingCtx};
use crate::shamir::{DecodeError, ShamirCtx};
use crate::v3s::{self, SessionId, SessionKind};

/// A centrally generated key pair, for tests of the public-key algebra only.
pub(crate) fn central_keygen(ring: &RingCtx, seed: &[u8]) -> (Mpk, Poly, Poly) {
    let mut rng = ShakeRng::from_parts(&[b"test/central-keygen", seed]);
    let sampler = GaussianSampler::new(4.0);
    let s = sampler.sample_poly(ring.m, ring.d, &mut rng);
    let s_prime = sampler.sample_poly(ring.m, ring.d, &mut rng);
    let rho_a = rng.next_bytes32();
    let rho_t = rng.next_bytes32();
    let a = ring.expand_a(&rho_a);
    let pb0 = ring.add(&ring.mul(&a, &s), &s_prime);
    let b = ring.sub(&ring.constant(ring.m.reduce_u64(ring.params.beta())), &pb0);
    (Mpk::new(ring, MasterPubKey { rho_a, rho_t, b }), s_prime, s)
}

#[test]
fn c1v2_ring_ntt_matches_schoolbook() {
    for params in [
        C1Params::TOY_D256,
        C1Params::P_R4096,
        C1Params::P_R4096_N2000,
    ] {
        let ring = RingCtx::new(params);
        let d = ring.d;
        let mut rng = ShakeRng::from_parts(&[b"ntt-test"]);
        let a = Poly(
            (0..d)
                .map(|_| rng.next_mod_q(params.q, params.q_bits))
                .collect(),
        );
        let mut b = ring.zero();
        // Sparse b keeps the schoolbook product cheap.
        for k in [0usize, 1, 7, d / 2, d - 1] {
            b.0[k] = rng.next_mod_q(params.q, params.q_bits);
        }
        let fast = ring.mul(&ring.ntt(&a), &b);
        let mut slow = vec![0u64; d];
        for (j, &bj) in b.0.iter().enumerate() {
            if bj == 0 {
                continue;
            }
            for i in 0..d {
                let prod = ring.m.mul(a.0[i], bj);
                let k = i + j;
                if k < d {
                    slow[k] = ring.m.add(slow[k], prod);
                } else {
                    slow[k - d] = ring.m.sub(slow[k - d], prod);
                }
            }
        }
        assert_eq!(fast.0, slow, "{}", params.name);
        assert_eq!(ring.inv_ntt(&ring.ntt(&a)), a);
        let (c0, c1) = ring.decomp(&a);
        let beta = ring.constant(ring.m.reduce_u64(params.beta()));
        assert_eq!(ring.add(&ring.mul(&ring.ntt(&beta), &c0), &c1), a);
        let m_bound = params.m_decomp() as i64;
        assert!(c0.0.iter().all(|&c| ring.m.to_centered(c).abs() <= m_bound));
        assert!(
            c1.0.iter()
                .all(|&c| ring.m.to_centered(c).abs() <= (params.beta() / 2) as i64)
        );
    }
}

/// tests.md R-16. The narrow table has 192-bit thresholds (v1 had 53 bits and claimed 106);
/// the samples pass a chi-square test at sigma 4 and 18; every wide sampler in the parameter
/// sets uses the weights `1, 2, 4, ...` with a base width that smooths their kernel lattice.
#[test]
fn c1v2_gaussian_sampler_precision() {
    for sigma in [1.0f64, 4.0, 6.324_555_320_336_759, 18.0] {
        let cdt = NarrowCdt::new(sigma);
        // Probabilities sum to 1 and the tail entries are distinct, far below 2^-53.
        let total: f64 = cdt.pmf_abs().iter().sum();
        assert!((total - 1.0).abs() < 1e-12, "sigma {sigma}: total {total}");
        let gap = cdt.min_threshold_gap_log2();
        assert!(
            gap < -106.0 && gap > -192.0,
            "sigma {sigma}: smallest gap 2^{gap:.1}"
        );
        // The table agrees with exp(-k^2 / 2 sigma^2) where f64 can still tell.
        let p0 = cdt.pmf_abs()[0];
        for k in [1usize, 2, 5, (3.0 * sigma) as usize] {
            let want = 2.0 * (-((k * k) as f64) / (2.0 * sigma * sigma)).exp() * p0;
            let got = cdt.pmf_abs()[k];
            assert!(
                (got / want - 1.0).abs() < 1e-12,
                "sigma {sigma} k {k}: {got} vs {want}"
            );
        }
        // Tail cut: the last table entry has mass below 2^-140.
        assert!(cdt.pmf_abs().last().unwrap().log2() < -140.0);
    }
    for sigma in [4.0f64, 18.0] {
        let cdt = NarrowCdt::new(sigma);
        let mut rng = ShakeRng::from_parts(&[b"chi-square", &sigma.to_le_bytes()]);
        let samples = 400_000usize;
        let span = (4.0 * sigma) as i64;
        let mut counts = vec![0u64; (2 * span + 3) as usize];
        let (mut sum, mut sum_sq) = (0f64, 0f64);
        for _ in 0..samples {
            let x = cdt.sample(&mut rng);
            sum += x as f64;
            sum_sq += (x * x) as f64;
            let bin = if x < -span {
                0
            } else if x > span {
                2 * span + 2
            } else {
                x + span + 1
            };
            counts[bin as usize] += 1;
        }
        let pmf = |x: i64| {
            let k = x.unsigned_abs() as usize;
            cdt.pmf_abs()[k] * if k == 0 { 1.0 } else { 0.5 }
        };
        let tail: f64 = (span + 1..cdt.pmf_abs().len() as i64).map(pmf).sum();
        let mut chi = 0.0;
        for (bin, &c) in counts.iter().enumerate() {
            let p = if bin == 0 || bin as i64 == 2 * span + 2 {
                tail
            } else {
                pmf(bin as i64 - span - 1)
            };
            let e = p * samples as f64;
            chi += (c as f64 - e) * (c as f64 - e) / e;
        }
        let dof = (counts.len() - 1) as f64;
        // 5 standard deviations of the chi-square distribution.
        assert!(
            chi < dof + 5.0 * (2.0 * dof).sqrt(),
            "sigma {sigma}: chi2 {chi:.1}, dof {dof}"
        );
        let var = sum_sq / samples as f64 - (sum / samples as f64).powi(2);
        assert!(
            (var.sqrt() / sigma - 1.0).abs() < 0.01,
            "sigma {sigma}: measured {}",
            var.sqrt()
        );
        eprintln!(
            "sigma {sigma}: chi2 {chi:.1} at {dof} dof, measured sd {:.4}",
            var.sqrt()
        );
    }
    for params in [C1Params::P_R4096, C1Params::P_R4096_N2000] {
        let setup = Setup::outside_profile(params, 100, 33);
        let mut widths = vec![
            params.sigma_s_deal,
            params.sigma_p_deal,
            params.sigma_p_prime_deal,
            params.sigma_r,
        ];
        for spec in [DealingSpec::dkg(&setup), DealingSpec::prep(&setup, 0)] {
            for b in &spec.blocks {
                widths.push(v3s::sigma_y(b.rows, b.dim, b.sigma_deal));
            }
        }
        for sigma in widths {
            let sampler = GaussianSampler::new(sigma);
            let (base, weights) = sampler.structure();
            assert!(weights.iter().enumerate().all(|(j, &w)| w == 1i64 << j));
            assert!(
                sampler.kernel_smoothing_holds(),
                "sigma {sigma}: base {base}"
            );
            let norm = weights
                .iter()
                .map(|&w| (w as f64).powi(2))
                .sum::<f64>()
                .sqrt();
            assert!((base * norm / sigma - 1.0).abs() < 1e-12);
            if weights.len() > 1 {
                assert!(base >= 5.0);
            }
        }
    }
    // A wide sampler has the width it claims.
    let sigma = 3.0e6;
    let sampler = GaussianSampler::new(sigma);
    let mut rng = ShakeRng::from_parts(&[b"wide"]);
    let n = 200_000;
    let sum_sq: f64 = (0..n)
        .map(|_| (sampler.sample_i64(&mut rng) as f64).powi(2))
        .sum();
    assert!(((sum_sq / n as f64).sqrt() / sigma - 1.0).abs() < 0.01);
}

#[test]
fn c1v2_rs_decoder_radius_and_agreement() {
    let q = C1Params::P_R4096.q;
    for (n, f) in [(10usize, 3usize), (100, 33)] {
        let sh = ShamirCtx::new(q, n);
        let mut rng = ShakeRng::from_parts(&[b"rs", &(n as u32).to_le_bytes()]);
        let cols = 24;
        let secret: Vec<u64> = (0..cols).map(|_| rng.next_mod_q(q, 61)).collect();
        let shares = sh.share(&secret, f, &mut rng);
        let seed = [7u8; 32];
        let all: Vec<usize> = (0..n).collect();
        let decode = |parties: &[usize], rows: &[Vec<u64>], agree: usize| {
            let refs: Vec<&[u64]> = rows.iter().map(|r| r.as_slice()).collect();
            sh.decode_interleaved(f, agree, parties, &refs, &seed)
        };
        // Clean.
        let out = decode(&all, &shares, 2 * f + 1).unwrap();
        assert_eq!(out.value_at_zero, secret);
        assert!(out.off.is_empty());
        // f errors anywhere: decoded, and exactly the wrong rows are reported.
        let mut bad = shares.clone();
        for i in 0..f {
            bad[2 * i + 1][i % cols] = sh.m.add(bad[2 * i + 1][i % cols], 1 + i as u64);
        }
        let out = decode(&all, &bad, 2 * f + 1).unwrap();
        assert_eq!(out.value_at_zero, secret);
        assert_eq!(out.off, (0..f).map(|i| 2 * i + 1).collect::<Vec<_>>());
        // f + 1 errors: fewer than 2f + 1 rows agree, so no answer rather than a wrong one.
        bad[0][0] = sh.m.add(bad[0][0], 1);
        if n == 3 * f + 1 {
            assert_eq!(
                decode(&all, &bad, 2 * f + 1),
                Err(DecodeError::NotYetDecodable)
            );
        }
        // e errors and s erasures with e + s = f.
        let e = f / 2;
        let s = f - e;
        let mut rows = shares.clone();
        for i in 0..e {
            rows[i][0] = sh.m.add(rows[i][0], 5);
        }
        let present: Vec<usize> = (0..n - s).collect();
        let out = decode(&present, &rows[..n - s], 2 * f + 1).unwrap();
        assert_eq!(out.value_at_zero, secret);
        assert_eq!(out.off.len(), e);
        // A second polynomial through f honest points plus f chosen points gathers only 2f.
        let other = sh.share(
            &(0..cols).map(|_| rng.next_mod_q(q, 61)).collect::<Vec<_>>(),
            f,
            &mut rng,
        );
        let mut mixed = shares.clone();
        for i in 0..f {
            mixed[n - 1 - i] = other[n - 1 - i].clone();
        }
        let out = decode(&all, &mixed, 2 * f + 1).unwrap();
        assert_eq!(out.value_at_zero, secret);
        // With only f + 1 honest rows delivered next to the f wrong ones: not decodable.
        let subset: Vec<usize> = (0..f + 1).chain(n - f..n).collect();
        let sub_rows: Vec<Vec<u64>> = subset.iter().map(|&i| mixed[i].clone()).collect();
        assert_eq!(
            decode(&subset, &sub_rows, 2 * f + 1),
            Err(DecodeError::NotYetDecodable)
        );
    }
}

#[test]
fn c1v2_v3s_spectral_bound() {
    // B_R >= s_1(R^T R) for the shapes in use (IMPLEMENTATION_NOTES §V3S).
    let session = SessionId {
        kind: SessionKind::Prep,
        chain: 1,
        epoch: 0,
        pool: 0,
    };
    for (rows, dim) in [(384usize, 8192usize), (384, 4096), (384, 512), (384, 256)] {
        let mut worst = 0.0f64;
        for trial in 0..3u8 {
            let blocks = [v3s::V3sSpec {
                rows,
                dim,
                sigma_deal: 1.0,
                degree: 1,
            }];
            let shape = v3s::Shape {
                session: &session,
                blocks: &blocks,
                masked: 4,
                projected: v3s::PROJECTED,
            };
            let statement =
                shape.statement(&ShamirCtx::new(C1Params::P_R4096.q, 4), 0, &[trial; 32]);
            let ch =
                v3s::Challenge::derive(&v3s::matrix_seed(&statement, &[0u8; 32], 0), rows, dim);
            worst = worst.max(ch.spectral_norm_sq(40));
        }
        let bound = v3s::b_r(rows, dim);
        eprintln!("rows {rows} dim {dim}: s1(R^T R) = {worst:.0}, B_R = {bound:.0}");
        assert!(worst < bound);
    }
}

#[test]
fn c1v2_ibe_roundtrip_with_central_trapdoor() {
    for params in [C1Params::TOY_D256, C1Params::P_R4096] {
        let ring = RingCtx::new(params);
        let setup = Setup::outside_profile(params, 4, 1);
        let (mpk, _s_prime, s) = central_keygen(&ring, b"roundtrip");
        let id = b"chain/epoch/height/outcome";
        let ct = ibe::encrypt_with_seed(&ring, &mpk, id, b"attack at dawn", b"aad", [9; 32]);
        assert_eq!(ct.kem_bytes.len(), params.ct_kem_bytes());
        let mut rng = ShakeRng::from_parts(&[b"extract"]);
        let key = ibe::extract_with_trapdoor(&ring, &mpk, &s, id, &mut rng);
        ibe::key_valid(&ring, &mpk, &setup.key_bounds(), id, &key).unwrap();
        assert_eq!(
            ibe::decrypt(&ring, &mpk, &setup.key_bounds(), id, &key, &ct, b"aad").unwrap(),
            b"attack at dawn"
        );
        // A key for another identity does not satisfy this identity's equation.
        let other = ibe::extract_with_trapdoor(&ring, &mpk, &s, b"other", &mut rng);
        assert_eq!(
            ibe::key_valid(&ring, &mpk, &setup.key_bounds(), id, &other),
            Err(ibe::C1Error::KeyEquation)
        );
        // Posted form round-trips and is smaller than three ring elements.
        let posted = key.to_posted_bytes(&ring);
        let back = ibe::IdentityKey::from_posted_bytes(&ring, &mpk, id, &posted).unwrap();
        assert_eq!(back, key);
        eprintln!(
            "{}: ct {} B, posted key {} B",
            params.name,
            ct.byte_len(),
            posted.len()
        );
    }
}

/// `consistency-liveness.md` Proposition K3 (b), on the code. A holder of the trapdoor adds the
/// kernel vector `(x s' - y, x s, x, 0)` with `beta x = y (mod q)` to a key. The result satisfies
/// the key equation and the bound on the total norm, which was all of `KeyValid`, and decodes
/// honest ciphertexts wrongly: a second valid-looking key on which decryption returns
/// `FoReencryptionMismatch` where the first key returns the plaintext. `KeyValid` now bounds the
/// coefficients of `c0` by `M` and refuses it; and it bounds `z3`, as the decryption-failure
/// bound of params.md §7.3 assumes.
#[test]
fn c1v2_key_valid_bounds_the_high_part_and_the_identity_block() {
    let params = C1Params::TOY_D256;
    let ring = RingCtx::new(params);
    let setup = Setup::new(params, 4, 1);
    let bounds = setup.key_bounds();
    let (mpk, s_prime, s) = central_keygen(&ring, b"second-key");
    let id = b"an identity";
    let mut rng = ShakeRng::from_parts(&[b"second-key/extract"]);
    let key = ibe::extract_with_trapdoor(&ring, &mpk, &s, id, &mut rng);
    ibe::key_valid(&ring, &mpk, &bounds, id, &key).unwrap();

    let (x, y) = (1u64 << 30, 139_263u64 << 18);
    assert_eq!(
        ring.m.mul(ring.m.reduce_u64(params.beta()), x),
        y,
        "beta x = y mod q"
    );
    let xs = ring.constant(x);
    let bad = ibe::IdentityKey {
        z_full0: ring.add(
            &key.z_full0,
            &ring.sub(&ring.mul(&ring.ntt(&s_prime), &xs), &ring.constant(y)),
        ),
        z1: ring.add(&key.z1, &ring.mul(&ring.ntt(&s), &xs)),
        c0: ring.add(&key.c0, &xs),
        z3: key.z3.clone(),
    };
    // The two conditions KeyValid had.
    let h_id = ring.expand_h_id(id);
    let lhs = ring.add(
        &ring.add(&bad.z_full0, &ring.mul(&mpk.a, &bad.z1)),
        &ring.add(&ring.mul(&mpk.b, &bad.c0), &ring.mul(&h_id, &bad.z3)),
    );
    assert_eq!(lhs, mpk.t, "the key equation holds");
    assert!(
        ring.norm_sq(&[&bad.z_full0, &bad.z1, &bad.c0, &bad.z3])
            .sqrt()
            <= bounds.b_z,
        "within B_z"
    );
    // It does not decode.
    let wrong_bits = |k: &ibe::IdentityKey, seed: [u8; 32]| {
        let ct = ibe::encrypt_with_seed(&ring, &mpk, id, b"m", b"", seed);
        let raw = ibe::kem_decaps_raw(&ring, k, &ct.kem_bytes).unwrap();
        let quarter = (params.q >> 2) as i64;
        (0..256)
            .filter(|&i| ((raw[i].abs() > quarter) as u8) != (seed[i >> 3] >> (i & 7)) & 1)
            .count()
    };
    for t in 0..8u8 {
        assert_eq!(wrong_bits(&key, [t; 32]), 0);
        assert!(
            wrong_bits(&bad, [t; 32]) > 64,
            "seed {t}: {} bits wrong",
            wrong_bits(&bad, [t; 32])
        );
    }
    // It is refused, by KeyValid, by Dec and as a posted key.
    assert_eq!(
        ibe::key_valid(&ring, &mpk, &bounds, id, &bad),
        Err(ibe::C1Error::KeyHighPart)
    );
    let ct = ibe::encrypt_with_seed(&ring, &mpk, id, b"m", b"", [1; 32]);
    assert_eq!(
        ibe::decrypt(&ring, &mpk, &bounds, id, &key, &ct, b"").unwrap(),
        b"m"
    );
    assert_eq!(
        ibe::decrypt(&ring, &mpk, &bounds, id, &bad, &ct, b""),
        Err(ibe::C1Error::KeyHighPart)
    );
    let posted = |k: &ibe::IdentityKey| crate::release::PostedKey {
        height: 1,
        id: id.to_vec(),
        bytes: k.to_posted_bytes(&ring),
    };
    assert_eq!(posted(&key).verify(&setup, &ring, &mpk), Some(key.clone()));
    assert_eq!(posted(&bad).verify(&setup, &ring, &mpk), None);
    // A coefficient of c0 at M passes and one above does not.
    let m = params.m_decomp();
    let at = |v: u64| ibe::IdentityKey {
        c0: ring.constant(v),
        ..key.clone()
    };
    let high = |k: &ibe::IdentityKey| {
        ibe::key_valid(
            &ring,
            &mpk,
            &ibe::KeyBounds {
                b_z: f64::MAX,
                ..bounds
            },
            id,
            k,
        )
    };
    let complete =
        |k: ibe::IdentityKey| ibe::IdentityKey::complete(&ring, &mpk, &h_id, k.z1, k.c0, k.z3);
    assert_eq!(high(&complete(at(m))), Ok(()));
    assert_eq!(high(&complete(at(params.q - m))), Ok(()));
    assert_eq!(high(&complete(at(m + 1))), Err(ibe::C1Error::KeyHighPart));
    // The identity block: a key made with the trapdoor and a wide p3 satisfies the equation and
    // the total norm, and is refused on z3.
    let wide = GaussianSampler::new(2f64.powi(44)).sample_poly(ring.m, ring.d, &mut rng);
    assert!(ring.norm_sq(&[&wide]).sqrt() > bounds.b_3);
    let p0 = GaussianSampler::new(params.sigma_p_deal).sample_poly(ring.m, ring.d, &mut rng);
    let p1 = GaussianSampler::new(params.sigma_p_deal).sample_poly(ring.m, ring.d, &mut rng);
    let w = ring.add(
        &p0,
        &ring.add(&ring.mul(&mpk.a, &p1), &ring.mul(&h_id, &wide)),
    );
    let (c0, _) = ring.decomp(&ring.sub(&mpk.t, &w));
    let z1 = ring.add(&p1, &ring.mul(&ring.ntt(&s), &c0));
    let heavy = ibe::IdentityKey::complete(&ring, &mpk, &h_id, z1, c0, wide);
    assert!(
        ring.norm_sq(&[&heavy.z_full0, &heavy.z1, &heavy.c0, &heavy.z3])
            .sqrt()
            <= bounds.b_z
    );
    assert_eq!(
        ibe::key_valid(&ring, &mpk, &bounds, id, &heavy),
        Err(ibe::C1Error::KeyIdentityBlockNorm)
    );
}
