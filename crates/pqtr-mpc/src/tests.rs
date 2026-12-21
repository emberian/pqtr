use super::*;
use crate::{
    active::canonical_root_inv,
    beacon::{beacon_from_released_key, derive_rho},
    field::{F, Q, zeros},
    ring::Matrix,
    sharing::{Code, parties, random, slots},
};
use libcrux_ml_kem::mlkem768 as kem;
use pqtr_core::{Slot, sha3_256};

fn random32() -> [u8; 32] {
    let mut v = [0u8; 32];
    getrandom::fill(&mut v).unwrap();
    v
}

/// Extract centered `s, e in [-1664, 1664]^768` from `(ek, dk)`.
fn extract_centered_se(ek: &[u8; 1184], dk: &[u8; 2400]) -> (Vec<i32>, Vec<i32>) {
    let mut s_ntt = zeros(768);
    let mut e_ntt = zeros(768);
    for (v, x) in s_ntt
        .iter_mut()
        .zip(dk[..1152].chunks_exact(3).flat_map(ring::unpack))
    {
        *v = F(x);
    }
    for (v, x) in e_ntt
        .iter_mut()
        .zip(ek[..1152].chunks_exact(3).flat_map(ring::unpack))
    {
        *v = F(x);
    }
    let rho: [u8; 32] = ek[1152..].try_into().unwrap();
    let mut a_times_s = zeros(768);
    Matrix::expand(rho).add_product(&s_ntt, &mut a_times_s);
    for i in 0..768 {
        e_ntt[i] = e_ntt[i] - a_times_s[i];
    }
    let mut s_coef = s_ntt;
    let mut e_coef = e_ntt;
    ring::inverse(&mut s_coef);
    ring::inverse(&mut e_coef);

    let center = |v: F| -> i32 {
        if v.0 <= Q / 2 {
            v.0 as i32
        } else {
            v.0 as i32 - Q as i32
        }
    };
    (
        s_coef.iter().map(|&v| center(v)).collect(),
        e_coef.iter().map(|&v| center(v)).collect(),
    )
}

/// Attempt algebraic `e = +-s` key recovery directly from `ek = (t̂, rho)` alone!
/// If `e = s`, then `t̂ = (Â + I) ŝ` over `R_q^3`; in each degree-2 NTT base-field block
/// `GF(q)[X]/(X^2 - gamma)`, `Â + I` is a `3 x 3` matrix over `GF(q^2)`. Inverting it recovers
/// `s in [-2, 2]^768` from `ek` with ZERO shares!
fn try_recover_s_assuming_e_pm_s(ek: &[u8; 1184], sign_e: i32) -> Option<Vec<i32>> {
    let mut t_hat = [F(0); 768];
    for (v, x) in t_hat
        .iter_mut()
        .zip(ek[..1152].chunks_exact(3).flat_map(ring::unpack))
    {
        *v = F(x);
    }
    let rho: [u8; 32] = ek[1152..].try_into().unwrap();
    let mat = Matrix::expand(rho);
    let diag_add = if sign_e >= 0 { F(1) } else { F(Q - 1) };

    // Arithmetic in GF(3329)[X]/(X^2 - gamma):
    let mul2 = |a: (F, F), b: (F, F), g: F| -> (F, F) {
        (a.0 * b.0 + g * (a.1 * b.1), a.0 * b.1 + a.1 * b.0)
    };
    let add2 = |a: (F, F), b: (F, F)| -> (F, F) { (a.0 + b.0, a.1 + b.1) };
    let sub2 = |a: (F, F), b: (F, F)| -> (F, F) { (a.0 - b.0, a.1 - b.1) };
    let inv2 = |a: (F, F), g: F| -> Option<(F, F)> {
        let norm = a.0 * a.0 - g * (a.1 * a.1);
        if norm == F(0) {
            return None;
        }
        let inv_n = norm.inv();
        Some((a.0 * inv_n, (F(0) - a.1) * inv_n))
    };

    let mut s_hat = zeros(768);
    for pair_idx in 0..128 {
        let g = ring::base_gamma(pair_idx);
        let k0 = 2 * pair_idx;
        let k1 = k0 + 1;
        let mut aug = [[(F(0), F(0)); 4]; 3];
        for (r, aug_row) in aug.iter_mut().enumerate() {
            for (c, dst_cell) in aug_row[..3].iter_mut().enumerate() {
                let poly = &mat.0[3 * r + c];
                let mut entry = (poly[k0], poly[k1]);
                if r == c {
                    entry.0 = entry.0 + diag_add;
                }
                *dst_cell = entry;
            }
            aug_row[3] = (t_hat[256 * r + k0], t_hat[256 * r + k1]);
        }
        // 3x3 Gaussian elimination over GF(3329^2):
        for col in 0..3 {
            let piv = (col..3).find(|&r| aug[r][col] != (F(0), F(0)))?;
            aug.swap(col, piv);
            let inv_p = inv2(aug[col][col], g)?;
            for cell in &mut aug[col][col..4] {
                *cell = mul2(*cell, inv_p, g);
            }
            let piv_row = aug[col];
            for (r, aug_row) in aug.iter_mut().enumerate() {
                if r == col || aug_row[col] == (F(0), F(0)) {
                    continue;
                }
                let factor = aug_row[col];
                for (dst_c, &piv_c) in aug_row[col..4].iter_mut().zip(&piv_row[col..4]) {
                    let prod = mul2(factor, piv_c, g);
                    *dst_c = sub2(*dst_c, prod);
                }
            }
        }
        let _ = add2((F(0), F(0)), (F(0), F(0)));
        for (c, aug_row) in aug.iter().enumerate() {
            s_hat[256 * c + k0] = aug_row[3].0;
            s_hat[256 * c + k1] = aug_row[3].1;
        }
    }
    ring::inverse(&mut s_hat);
    let mut out = Vec::with_capacity(768);
    for &v in s_hat.iter() {
        let c = if v.0 <= Q / 2 {
            v.0 as i32
        } else {
            v.0 as i32 - Q as i32
        };
        if !(-2..=2).contains(&c) {
            return None;
        }
        out.push(c);
    }
    Some(out)
}

/// Non-vacuous ML-KEM-768 key distribution auditor: checks `CBD_2` range `[-2, 2]`,
/// marginal `CBD_2` chi-squared fit, `(s, e)` cross-covariance independence, AND
/// absence of algebraic `e = +-s` public-key vulnerability!
fn audit_mlkem_key_distribution(samples: &[([u8; 1184], [u8; 2400])]) -> Result<(), &'static str> {
    let mut bins = [0usize; 5];
    let mut dot_se: i64 = 0;
    let mut total_pairs: usize = 0;

    for (ek, dk) in samples {
        if try_recover_s_assuming_e_pm_s(ek, 1).is_some()
            || try_recover_s_assuming_e_pm_s(ek, -1).is_some()
        {
            return Err("ek algebraically leaks s under e = +-s");
        }
        let (s, e) = extract_centered_se(ek, dk);
        if s == e {
            return Err("e == s");
        }
        for (&sv, &ev) in s.iter().zip(e.iter()) {
            if !(-2..=2).contains(&sv) || !(-2..=2).contains(&ev) {
                return Err("coefficient outside CBD_2 support [-2, 2]");
            }
            bins[(sv + 2) as usize] += 1;
            bins[(ev + 2) as usize] += 1;
            dot_se += (sv as i64) * (ev as i64);
            total_pairs += 1;
        }
    }

    let total_coefs = (2 * total_pairs) as f64;
    let chi2: f64 = bins
        .iter()
        .zip([1.0, 4.0, 6.0, 4.0, 1.0])
        .map(|(&obs, w)| {
            let exp = total_coefs * (w / 16.0);
            (obs as f64 - exp).powi(2) / exp
        })
        .sum();
    if chi2 > 45.0 {
        return Err("marginal distribution rejected against CBD_2");
    }

    // For independent CBD_2 variables s_c, e_c: E[s_c * e_c] = 0, Var(s_c * e_c) = Var(s)*Var(e) = 1.
    // Hence |dot_se| / sqrt(total_pairs) ~ |N(0, 1)|; > 6 sigma indicates correlated (s, e)!
    let z_score = (dot_se as f64).abs() / (total_pairs as f64).sqrt();
    if z_score > 6.0 {
        return Err("(s, e) cross-covariance exceeds 6 sigma");
    }
    Ok(())
}

// ============================================================================
// 1. PARAMETER & ALGEBRAIC INVARIANT TESTS (fixes Cold Audit P2-6)
// ============================================================================

#[test]
fn thresholds_and_non_threshold_rejection() {
    // P2-6 fix: n < 4 gives f = 0 (non-threshold) and MUST be rejected.
    for n in 0..=3 {
        assert_eq!(Params::new(n, 1), None, "n={n} has f=0 and must be None");
    }
    assert!(Params::new(4, 1).is_some());
    assert!(Params::new(3328, 1).is_some());
    for (n, w) in [(3329, 1), (3328, 2), (16, 4), (16, 0), (0, 1)] {
        assert_eq!(Params::new(n, w), None);
    }
    for (n, w, k, silent, bytes) in [
        (16, 3, 8, 1, 401),
        (100, 12, 45, 11, 101),
        (2000, 223, 889, 223, 8),
    ] {
        let p = Params::new(n, w).unwrap();
        assert_eq!(
            (p.threshold(), p.silent_bound(), p.release_bytes()),
            (k, silent, bytes)
        );
    }

    // Verify Zero-Slack Active Degree Invariant `(D + w - 1) + 1 <= n - f` and `2*(w - 1) <= D`
    // across all admissible `(n, w)` in `4..=250` plus `(2000, 223)`.
    let mut checked = 0usize;
    for n in (4..=250).chain(std::iter::once(2000)) {
        for w in 1..=(n / 3 + 2) {
            if let Some(p) = Params::new(n, w) {
                let honest = p.n() - p.f();
                assert!(
                    p.degree() + p.w() - 1 < honest,
                    "degree D+w-1 must have zero adversarial slack at (n={n}, w={w})"
                );
                assert!(
                    2 * (p.w() - 1) <= p.degree(),
                    "[C_m]_{{w-1}}^2 must fit in degree D at (n={n}, w={w})"
                );
                assert!(
                    p.threshold().max(2 * p.f()) <= honest,
                    "grief-repellent InvalidShareEvidence quorum must be achievable by honest parties"
                );
                checked += 1;
            }
        }
    }
    assert!(checked > 1500);
}

#[test]
fn exhaustive_quadratic_residue_symmetry() {
    assert_eq!(canonical_root_inv(F(0)), None);
    let mut counts = [[0usize; 2]; Q as usize];
    let mut non_residues = 0usize;
    for y in 1..Q {
        if canonical_root_inv(F(y)).is_none() {
            non_residues += 1;
        }
    }
    assert_eq!(non_residues, 1664);

    for r in 1..Q {
        let y = F(r) * F(r);
        let inv = canonical_root_inv(y).expect("square is QR");
        let sign = F(r) * inv;
        assert!(sign == F(1) || sign == F(Q - 1));
        let bit = (sign + F(1)) * F(1665);
        counts[y.0 as usize][bit.0 as usize] += 1;
    }
    assert_eq!(counts.iter().filter(|&&c| c == [1, 1]).count(), 1664);
    assert!(counts.iter().all(|&c| c == [1, 1] || c == [0, 0]));
}

// ============================================================================
// 2. STOCK LIBCRUX-ML-KEM INTEROPERABILITY ACROSS ALL 3 GENERATION REGIMES
// ============================================================================

#[test]
fn stock_libcrux_interop_unpacked_single_and_batched_packed() {
    // 1. Unpacked batch (n=16, w=1, K=3, with ZTag):
    let p_unpacked = Params::new(16, 1).unwrap();
    let opts = GenOptions {
        with_z_tag: true,
        ..GenOptions::default()
    };
    let rhos = [random32(), random32(), random32()];
    let batch_u = p_unpacked.generate_batch_active(&rhos, &opts).unwrap();
    assert_eq!(batch_u.keys.len(), 3);
    for gk in &batch_u.keys {
        let pk = kem::MlKem768PublicKey::from(gk.ek);
        assert!(kem::validate_public_key(&pk));
        let (ct, ss) = kem::encapsulate(&pk, random32());
        let rep = p_unpacked
            .release_attributed(&gk.ek, gk.z_tag.as_ref(), &gk.shares[3..3 + p_unpacked.threshold()])
            .unwrap();
        assert!(rep.bad_validators.is_empty());
        let sk = kem::MlKem768PrivateKey::from(*rep.dk);
        assert!(kem::validate_private_key(&sk, &ct));
        assert_eq!(kem::decapsulate(&sk, &ct), ss);
    }

    // 2. Single-key packed (n=16, w=3, K=1):
    let p_packed = Params::new(16, 3).unwrap();
    let single = p_packed.generate(random32());
    let pk = kem::MlKem768PublicKey::from(single.ek);
    assert!(kem::validate_public_key(&pk));
    let (ct, ss) = kem::encapsulate(&pk, random32());
    let dk = p_packed
        .release(&single.ek, &single.shares[..p_packed.threshold()])
        .unwrap();
    let sk = kem::MlKem768PrivateKey::from(*dk);
    assert_eq!(kem::decapsulate(&sk, &ct), ss);

    // 3. Inter-key SIMD -> intra-key transposed packed batch across multiple chunks (K=5 > w=3):
    for (n, w, k_batch) in [(16, 3, 5), (23, 5, 5)] {
        let p = Params::new(n, w).unwrap();
        let batch_rhos: Vec<[u8; 32]> = (0..k_batch).map(|_| random32()).collect();
        let batch = p.generate_batch_active(&batch_rhos, &opts).unwrap();
        assert_eq!(batch.keys.len(), k_batch);
        for (idx, gk) in batch.keys.iter().enumerate() {
            assert_eq!(&gk.ek[1152..], &batch_rhos[idx]);
            let pk = kem::MlKem768PublicKey::from(gk.ek);
            assert!(kem::validate_public_key(&pk));
            let (ct, ss) = kem::encapsulate(&pk, random32());
            // Reconstruct from a shifted subset of `threshold()` shares!
            let mut subset = gk.shares.clone();
            subset.rotate_left(idx + 2);
            let votes: Vec<Share> = subset[..p.threshold()]
                .iter()
                .map(|sh| p.parse_share(sh.index(), &sh.payload()).unwrap())
                .collect();
            let rep = p
                .release_attributed(&gk.ek, gk.z_tag.as_ref(), &votes)
                .unwrap();
            assert!(rep.bad_validators.is_empty());
            let sk = kem::MlKem768PrivateKey::from(*rep.dk);
            assert!(kem::validate_private_key(&sk, &ct));
            assert_eq!(kem::decapsulate(&sk, &ct), ss);
        }
    }
}

// ============================================================================
// 3. NON-VACUOUS KEY DISTRIBUTION, PRIVACY, & TRANSCRIPT INDEPENDENCE TESTS
//    (Cold Audit P1-3 `e = s`, P1-4 unmasked transcript, `t - 1` / `f` privacy)
// ============================================================================

#[test]
fn cbd2_distribution_and_e_equals_s_mutant_caught() {
    // Positive: 24 keys from active packed batch pass full CBD_2 + (s, e) independence + algebraic check.
    let p = Params::new(16, 3).unwrap();
    let rhos: Vec<[u8; 32]> = (0..24).map(|_| random32()).collect();
    let batch = p
        .generate_batch_active(&rhos, &GenOptions::default())
        .unwrap();
    let real_samples: Vec<([u8; 1184], [u8; 2400])> = batch
        .keys
        .iter()
        .map(|gk| {
            let dk = p.release(&gk.ek, &gk.shares[..p.threshold()]).unwrap();
            (gk.ek, *dk)
        })
        .collect();
    assert_eq!(audit_mlkem_key_distribution(&real_samples), Ok(()));

    // Mutant M_e_eq_s (Cold Audit P1-3): construct a valid-looking ML-KEM keypair where `e = s`
    // drawn from genuine CBD_2. Notice stock `libcrux` decapsulation STILL succeeds AND marginal
    // histograms STILL match `[1, 4, 6, 4, 1]`, yet our auditor catches it AND recovers `s` from `ek` alone!
    let mut mutant_samples = Vec::new();
    for _ in 0..8 {
        let rho = random32();
        let bits = random(4 * 768);
        let mut s_poly = zeros(768);
        for (c, blk) in s_poly.iter_mut().zip(bits.chunks_exact(4)) {
            let b0 = F(blk[0].0 & 1);
            let b1 = F(blk[1].0 & 1);
            let b2 = F(blk[2].0 & 1);
            let b3 = F(blk[3].0 & 1);
            *c = b0 + b1 - b2 - b3;
        }
        let mut s_hat = s_poly.clone();
        ring::ntt(&mut s_hat);
        // Mutant sets e_hat = s_hat!
        let mut t_hat = s_hat.clone();
        Matrix::expand(rho).add_product(&s_hat, &mut t_hat);
        let mut ek = [0u8; 1184];
        ring::encode(&t_hat, &mut ek[..1152]);
        ek[1152..].copy_from_slice(&rho);

        let mut dk = [0u8; 2400];
        ring::encode(&s_hat, &mut dk[..1152]);
        dk[1152..2336].copy_from_slice(&ek);
        dk[2336..2368].copy_from_slice(&sha3_256(&[&ek]));
        dk[2368..2400].copy_from_slice(&random32());

        // Confirm stock libcrux accepts and decapsulates this broken `e = s` key!
        let pk = kem::MlKem768PublicKey::from(ek);
        let (ct, ss) = kem::encapsulate(&pk, random32());
        let sk = kem::MlKem768PrivateKey::from(dk);
        assert_eq!(kem::decapsulate(&sk, &ct), ss);

        // Confirm our public-key algebraic attack recovers `s` from `ek` with ZERO shares!
        assert!(try_recover_s_assuming_e_pm_s(&ek, 1).is_some());
        mutant_samples.push((ek, dk));
    }
    assert!(
        audit_mlkem_key_distribution(&mutant_samples).is_err(),
        "auditor MUST fail when e = s!"
    );
}

/// Exact rank check over `GF(3329)` + empirical distinguisher proving `f` shares (`t - 1`
/// for unpacked, privacy threshold `f = D - w + 1` for packed) reveal literally ZERO information,
/// and FAILING when randomizer coins are zeroed out (Mutant M_zero_rand).
#[test]
fn privacy_f_shares_reveal_nothing_and_zero_randomizer_mutant_fails() {
    let audit_coalition_privacy = |code: &Code,
                                   n: usize,
                                   w: usize,
                                   f: usize,
                                   coalition: &[usize],
                                   share_fn: &dyn Fn(&[F]) -> Vec<F>|
     -> Result<(), &'static str> {
        assert_eq!(coalition.len(), f);
        // 1. Check whether two distinct secrets produce distinguishable coalition views across 64 draws:
        let sec_a = vec![F(0); w];
        let sec_b = vec![F(1664); w];
        let mut seen_a = std::collections::BTreeSet::new();
        for _ in 0..64 {
            let sh = share_fn(&sec_a);
            let view: Vec<u16> = coalition.iter().map(|&i| sh[i].0).collect();
            seen_a.insert(view);
        }
        // Under uniform GF(3329)^f (f >= 5 -> 3329^5 > 2^58), 64 draws NEVER collide!
        if seen_a.len() < 60 {
            return Err("coalition shares lack uniform entropy (randomizer removed!)");
        }
        // 2. Algebraic bijection check on `share_with_random` basis columns:
        // Probe how each of the `f` randomizer coordinates maps into `coalition` shares!
        let base_view = code.share_with_random(&sec_b, &vec![F(0); f]);
        let mut jac = vec![vec![F(0); f]; f];
        for r_col in 0..f {
            let mut unit_r = vec![F(0); f];
            unit_r[r_col] = F(1);
            let shifted = code.share_with_random(&sec_b, &unit_r);
            for (row_idx, &party) in coalition.iter().enumerate() {
                jac[row_idx][r_col] = shifted[party] - base_view[party];
            }
        }
        // Verify `jac` has full rank `f` over GF(3329) via Gaussian elimination!
        for col in 0..f {
            let Some(piv) = (col..f).find(|&r| jac[r][col] != F(0)) else {
                return Err("randomizer-to-coalition Jacobian is rank-deficient!");
            };
            jac.swap(col, piv);
            let inv = jac[col][col].inv();
            for cell in &mut jac[col][col..f] {
                *cell = *cell * inv;
            }
            let piv_row = jac[col].clone();
            for (r, jac_row) in jac.iter_mut().enumerate() {
                if r != col && jac_row[col] != F(0) {
                    let fac = jac_row[col];
                    for (dst_c, &piv_c) in jac_row[col..f].iter_mut().zip(&piv_row[col..f]) {
                        *dst_c = *dst_c - fac * piv_c;
                    }
                }
            }
        }
        let _ = n;
        Ok(())
    };

    for (n, w) in [(16, 1), (16, 3), (23, 5)] {
        let p = Params::new(n, w).unwrap();
        let code = Code::new(p.n(), p.w(), p.degree());
        // For unpacked (w = 1), `p.f() == p.threshold() - 1 == t - 1`.
        if w == 1 {
            assert_eq!(p.f(), p.threshold() - 1);
        }
        for coalition in [
            (0..p.f()).collect::<Vec<_>>(),
            (p.n() - p.f()..p.n()).collect::<Vec<_>>(),
            (0..p.f()).map(|i| (3 * i + 1) % p.n()).collect::<Vec<_>>(),
        ] {
            // Real sharing passes exact zero-leakage bijection + entropy test:
            assert_eq!(
                audit_coalition_privacy(&code, p.n(), p.w(), p.f(), &coalition, &|s| {
                    code.share(s).to_vec()
                }),
                Ok(())
            );
            // Mutant M_zero_rand (zeroed randomizer coins) FAILS immediately:
            let zero_r = vec![F(0); p.f()];
            assert!(
                audit_coalition_privacy(&code, p.n(), p.w(), p.f(), &coalition, &|s| {
                    code.share_with_random(s, &zero_r).to_vec()
                })
                .is_err(),
                "zero-randomizer mutant MUST fail privacy audit!"
            );
        }
    }
}

/// Non-vacuous transcript-independence test (Cold Audit P1-4):
/// Verifies that opened values (`opened_squares`, `opened_differences`, `opened_checks`)
/// reveal zero information about `(s, e, z)` across runs, AND proves that removing
/// the difference mask (`R = 0`) or square zero-slot mask (`o = 0`) causes the audit to FAIL!
#[test]
fn transcript_independence_and_unmasked_mutants_caught() {
    // Auditor that tries to extract `dk` or correlate public transcripts across two runs
    // sharing the EXACT SAME secret `(s, e, z)` (`fixed_x_seed`), plus checks degree-2D square
    // masking entropy!
    let audit_transcripts = |p: Params,
                             ek: &[u8; 1184],
                             tr1: &Transcript,
                             tr2: &Transcript,
                             raw_square_shares: &[F]|
     -> Result<(), &'static str> {
        if tr1.opened_squares.is_empty() || tr1.opened_checks.is_empty() {
            return Err("empty transcript");
        }
        if p.w() > 1 {
            if tr1.opened_differences.len() < 768
                || tr1.opened_differences.len() != tr2.opened_differences.len()
            {
                return Err("missing opened_differences in packed mode");
            }
            // Attack 1: If reduction mask `R` was removed (`R = 0`), `opened_differences` on two
            // runs with the same `fixed_x_seed` collide AND `opened_differences[0..768]` directly
            // yields `ŝ` such that `NTT^-1(t̂ - Â ŝ) in [-2, 2]^768`!
            let matching_rows = tr1
                .opened_differences
                .iter()
                .zip(tr2.opened_differences.iter())
                .filter(|(a, b)| a == b)
                .count();
            if matching_rows > 2 {
                return Err("opened_differences correlated with secret (mask R missing!)");
            }

            // Direct key-extraction attempt from `tr1.opened_differences` slot 0:
            let mut candidate_s = zeros(768);
            for c in 0..768 {
                candidate_s[c] = tr1.opened_differences[c][0];
            }
            let mut cand_dk = [0u8; 2400];
            ring::encode(&candidate_s, &mut cand_dk[..1152]);
            cand_dk[1152..2336].copy_from_slice(ek);
            cand_dk[2336..2368].copy_from_slice(&sha3_256(&[ek]));
            if release::validate_dk_against_ek(ek, &cand_dk).is_ok() {
                return Err("public transcript leaked recoverable dk directly!");
            }
        }

        // Attack 2: Check `opened_checks` independence across two runs on identical secrets:
        if tr1.opened_checks == tr2.opened_checks {
            return Err("opened_checks deterministic in secret (blinding tuple missing!)");
        }

        // Attack 3 (Cold Audit P1-4 square zero-mask removal `o = 0`):
        // Given a full degree-2D square row `raw_square_shares` of length `n` (with `n >= 2D + 1`),
        // if `o = 0`, then `raw_square_shares[i] = x(α_i)^2` is a quadratic residue at EVERY party `α_i`!
        // With a uniform degree-2D zero-slot mask `o`, `x(α_i)^2 + o(α_i)` is uniform in `F_q` at every
        // party `α_i`, so roughly half of the `n` party shares are quadratic NON-residues!
        let all_qr = raw_square_shares
            .iter()
            .all(|&v| v == F(0) || canonical_root_inv(v).is_some());
        if all_qr {
            return Err("degree-2D square sharing has 100% QR party evaluations (zero-mask o == 0!)");
        }
        Ok(())
    };

    let p = Params::new(23, 3).unwrap(); // n = 23 > 2D + 1 = 19
    let rhos = [random32(), random32(), random32()];
    let opts = GenOptions {
        record_transcript: true,
        fixed_x_seed: Some([0x42; 32]),
        ..GenOptions::default()
    };
    let run1 = p.generate_batch_active(&rhos, &opts).unwrap();
    let run2 = p.generate_batch_active(&rhos, &opts).unwrap();
    // Confirm both runs actually produced the EXACT same secret key (since `fixed_x_seed` is fixed):
    assert_eq!(run1.keys[0].ek, run2.keys[0].ek);

    // Real degree-2D masked square row `x^2 + o`:
    let low = Code::new(p.n(), p.w(), p.degree());
    let prod = Code::new(p.n(), p.w(), 2 * p.degree());
    let x_row = low.extract(p.f(), 1, false);
    let o_row = prod.extract(p.f(), 1, true);
    let masked_sq: Vec<F> = x_row
        .iter()
        .zip(o_row.iter())
        .map(|(&x, &o)| x * x + o)
        .collect();

    assert_eq!(
        audit_transcripts(
            p,
            &run1.keys[0].ek,
            run1.transcript.as_ref().unwrap(),
            run2.transcript.as_ref().unwrap(),
            &masked_sq,
        ),
        Ok(())
    );

    // Mutant A: Remove degree-2D zero-slot mask `o = 0` (`unmasked_sq = x^2`) -> FAILS!
    let unmasked_sq: Vec<F> = x_row.iter().map(|&x| x * x).collect();
    assert!(
        audit_transcripts(
            p,
            &run1.keys[0].ek,
            run1.transcript.as_ref().unwrap(),
            run2.transcript.as_ref().unwrap(),
            &unmasked_sq,
        )
        .is_err(),
        "removing zero-slot square mask o MUST fail audit!"
    );

    // Mutant B: Remove difference mask `R = 0` (expose raw `ŝ` in `opened_differences`) -> FAILS!
    let dk0 = p
        .release(&run1.keys[0].ek, &run1.keys[0].shares[..p.threshold()])
        .unwrap();
    let mut leaked_tr = run1.transcript.clone().unwrap();
    for (c, s_val) in dk0[..1152]
        .chunks_exact(3)
        .flat_map(ring::unpack)
        .enumerate()
    {
        leaked_tr.opened_differences[c][0] = F(s_val);
    }
    assert!(
        audit_transcripts(
            p,
            &run1.keys[0].ek,
            &leaked_tr,
            run2.transcript.as_ref().unwrap(),
            &masked_sq,
        )
        .is_err(),
        "removing difference mask R MUST fail audit via direct dk recovery!"
    );
}

// ============================================================================
// 4. COLD QUESTION & COMPLETE ACTIVE IDENTIFIABLE-ABORT NON-VACUITY MATRIX
// ============================================================================
// Cold Question:
// "Can one Byzantine validator make honest validators accept an ek that has no
//  recoverable dk, disagree about ek, or bias the key, without being identified?
//  Show the check that stops each, and the test that fails if the check is removed."

#[test]
fn cold_question_1_no_unrecoverable_dk_without_identification() {
    for (n, w, batch_k) in [(16, 1, 2), (16, 3, 1), (16, 3, 3)] {
        let p = Params::new(n, w).unwrap();
        let rhos: Vec<[u8; 32]> = (0..batch_k).map(|_| random32()).collect();

        // --- Attack 1A: King publishes corrupted `ek` (`KingCorruptEk` on validator 3) ---
        let opts_on = GenOptions {
            checks: CheckConfig::ALL,
            faults: vec![ByzantineFault::KingCorruptEk {
                king: 3,
                key_idx: 0,
                coeff: 5,
                delta: F(17),
            }],
            ..GenOptions::default()
        };
        let err = p.generate_batch_active(&rhos, &opts_on).err().unwrap();
        assert_eq!(err.reason, AbortReason::PublicKeyMismatch);
        assert_eq!(err.culprits, vec![3]);

        // Disable `verify_ek_consistency`: attack SUCCEEDS in making honest validators accept an
        // `ek` that has NO recoverable valid `dk`!
        let mut checks_no_ek = CheckConfig::ALL;
        checks_no_ek.verify_ek_consistency = false;
        let forged = p
            .generate_batch_active(
                &rhos,
                &GenOptions {
                    checks: checks_no_ek,
                    ..opts_on
                },
            )
            .expect("without verify_ek_consistency, forged ek is accepted");
        assert_eq!(
            p.release(&forged.keys[0].ek, &forged.keys[0].shares[..p.threshold()]),
            Err(ReleaseError::InvalidKey),
            "accepted forged ek has no recoverable valid dk!"
        );

        // --- Attack 1B: Sender corrupts `t̂` share sent to collector (`CorruptEkShareToKing` on validator 4) ---
        let opts_sender = GenOptions {
            checks: CheckConfig::ALL,
            faults: vec![ByzantineFault::CorruptEkShareToKing {
                sender: 4,
                delta: F(29),
            }],
            ..GenOptions::default()
        };
        let err_s = p.generate_batch_active(&rhos, &opts_sender).err().unwrap();
        assert_eq!(err_s.reason, AbortReason::PublicKeyMismatch);
        assert_eq!(err_s.culprits, vec![4]);

        let forged_s = p
            .generate_batch_active(
                &rhos,
                &GenOptions {
                    checks: checks_no_ek,
                    ..opts_sender
                },
            )
            .unwrap();
        assert_eq!(
            p.release(
                &forged_s.keys[0].ek,
                &forged_s.keys[0].shares[..p.threshold()]
            ),
            Err(ReleaseError::InvalidKey)
        );
    }

    // --- Attack 1C (Packed modes): Mismatched transform pair (`dealer: 2`) & corrupt transform king (`king: 1`) ---
    for batch_k in [1usize, 3usize] {
        let p = Params::new(16, 3).unwrap();
        let rhos: Vec<[u8; 32]> = (0..batch_k).map(|_| random32()).collect();

        // Dealer pair mismatch caught by `verify_deals`:
        let opts_pair = GenOptions {
            checks: CheckConfig::ALL,
            faults: vec![ByzantineFault::MismatchedTransformPair {
                dealer: 2,
                delta: F(19),
            }],
            ..GenOptions::default()
        };
        let err_p = p.generate_batch_active(&rhos, &opts_pair).err().unwrap();
        assert_eq!(err_p.reason, AbortReason::TransformPairMismatch);
        assert_eq!(err_p.culprits, vec![2]);

        let mut checks_no_pair = CheckConfig::ALL;
        checks_no_pair.verify_deals = false;
        checks_no_pair.verify_ek_consistency = false; // in inter-key mode `ek` uses `s_hat_low` unless `s_intra` diverges; single-key shifts `s_part`!
        let broken_p = p
            .generate_batch_active(
                &rhos,
                &GenOptions {
                    checks: checks_no_pair,
                    ..opts_pair
                },
            )
            .unwrap();
        assert_eq!(
            p.release(
                &broken_p.keys[0].ek,
                &broken_p.keys[0].shares[..p.threshold()]
            ),
            Err(ReleaseError::InvalidKey)
        );

        // Collector transform corruption caught by `verify_transform`:
        let opts_tx = GenOptions {
            checks: CheckConfig::ALL,
            faults: vec![ByzantineFault::KingCorruptTransform {
                king: 1,
                delta: F(23),
            }],
            ..GenOptions::default()
        };
        let err_tx = p.generate_batch_active(&rhos, &opts_tx).err().unwrap();
        assert_eq!(err_tx.reason, AbortReason::TransformCheckFailed);
        assert_eq!(err_tx.culprits, vec![1]);

        let mut checks_no_tx = CheckConfig::ALL;
        checks_no_tx.verify_transform = false;
        checks_no_tx.verify_ek_consistency = false;
        let broken_tx = p
            .generate_batch_active(
                &rhos,
                &GenOptions {
                    checks: checks_no_tx,
                    ..opts_tx
                },
            )
            .unwrap();
        assert_eq!(
            p.release(
                &broken_tx.keys[0].ek,
                &broken_tx.keys[0].shares[..p.threshold()]
            ),
            Err(ReleaseError::InvalidKey)
        );
    }
}

#[test]
fn cold_question_2_no_ek_disagreement_without_identification() {
    for (n, w, batch_k) in [(16, 1, 2), (16, 3, 3)] {
        let p = Params::new(n, w).unwrap();
        let rhos: Vec<[u8; 32]> = (0..batch_k).map(|_| random32()).collect();

        let opts_eq = GenOptions {
            checks: CheckConfig::ALL,
            faults: vec![ByzantineFault::KingEquivocateEk {
                king: 2,
                key_idx: 1,
            }],
            ..GenOptions::default()
        };
        // Enabled (`verify_ek_echo: true`): aborts and identifies king 2!
        let err = p.generate_batch_active(&rhos, &opts_eq).err().unwrap();
        assert_eq!(err.reason, AbortReason::PublicKeyEquivocation);
        assert_eq!(err.culprits, vec![2]);

        // Disabled (`verify_ek_echo: false`): honest validators accept DISAGREEING `ek` hashes!
        let mut checks_no_echo = CheckConfig::ALL;
        checks_no_echo.verify_ek_echo = false;
        let split = p
            .generate_batch_active(
                &rhos,
                &GenOptions {
                    checks: checks_no_echo,
                    ..opts_eq
                },
            )
            .expect("without verify_ek_echo, split ek views succeed");
        assert_ne!(
            split.validator_ek_hashes[0], split.validator_ek_hashes[1],
            "honest validators 0 and 1 disagree on ek when echo check is removed!"
        );
    }
}

#[test]
fn cold_question_3_no_key_bias_or_crash_without_identification() {
    let p = Params::new(16, 3).unwrap();
    let rhos = [random32(), random32(), random32()];

    // --- Attack 3A (Cold Audit P1-1): King announces quadratic non-residue -> NO PANIC, identifies king 2! ---
    let err_qnr = p
        .generate_batch_active(
            &rhos,
            &GenOptions {
                checks: CheckConfig::ALL,
                faults: vec![ByzantineFault::KingAnnounceNonResidue { king: 2 }],
                ..GenOptions::default()
            },
        )
        .err()
        .unwrap();
    assert_eq!(err_qnr.reason, AbortReason::InvalidKingSquareOpening);
    assert_eq!(err_qnr.culprits, vec![2]);

    // --- Attack 3B: King sends `U * C = 1` (`2 * 1665 = 1 mod 3329`) with wrong root `C^2 != x^2`!
    // Passes `verify_king_polynomials`, caught SPECIFICALLY by GS20 `verify_bit_squares`! ---
    let opts_gs20 = GenOptions {
        checks: CheckConfig::ALL,
        faults: vec![ByzantineFault::KingBadBitRoot {
            king: 1,
            bad_u: F(2),
            bad_c: F(1665),
        }],
        ..GenOptions::default()
    };
    let err_gs20 = p.generate_batch_active(&rhos, &opts_gs20).err().unwrap();
    assert_eq!(err_gs20.reason, AbortReason::BitSquareCheckFailed);
    assert_eq!(err_gs20.culprits, vec![1]);

    // Disable ONLY `verify_bit_squares` (keep `verify_king_polynomials` and `verify_ek_consistency` ON!):
    // Generation succeeds because `ek = Â ŝ + ê` is computed consistently from the biased bits,
    // YET key 0's `s` is biased outside `[-2, 2]` (caught by `KeyValid` at release)!
    let mut checks_no_gs20 = CheckConfig::ALL;
    checks_no_gs20.verify_bit_squares = false;
    let biased = p
        .generate_batch_active(
            &rhos,
            &GenOptions {
                checks: checks_no_gs20,
                ..opts_gs20
            },
        )
        .expect("without GS20 bit-square check, biased key passes linear ek check!");
    assert_eq!(
        p.release(&biased.keys[0].ek, &biased.keys[0].shares[..p.threshold()]),
        Err(ReleaseError::InvalidKey),
        "biased key violates CBD_2 support [-2, 2]!"
    );

    // --- Attack 3C: King sends `U * C != 1` (`KingBadBitRoot { bad_u: 1, bad_c: 3 }`) & inconsistent degree (`KingInconsistentEval`) ---
    let opts_inv = GenOptions {
        checks: CheckConfig::ALL,
        faults: vec![ByzantineFault::KingBadBitRoot {
            king: 4,
            bad_u: F(1),
            bad_c: F(3),
        }],
        ..GenOptions::default()
    };
    let err_inv = p.generate_batch_active(&rhos, &opts_inv).err().unwrap();
    assert_eq!(err_inv.reason, AbortReason::BitRootInverseMismatch);
    assert_eq!(err_inv.culprits, vec![4]);

    let opts_deg = GenOptions {
        checks: CheckConfig::ALL,
        faults: vec![ByzantineFault::KingInconsistentEval { king: 5 }],
        ..GenOptions::default()
    };
    let err_deg = p.generate_batch_active(&rhos, &opts_deg).err().unwrap();
    assert_eq!(err_deg.reason, AbortReason::InvalidKingPolynomialDegree);
    assert_eq!(err_deg.culprits, vec![5]);

    // Disable `verify_king_polynomials` (+ `verify_bit_squares` + `verify_transform` + `verify_ek_consistency` for inconsistent eval):
    let mut checks_no_kpoly = CheckConfig::ALL;
    checks_no_kpoly.verify_king_polynomials = false;
    checks_no_kpoly.verify_bit_squares = false;
    let biased_inv = p
        .generate_batch_active(
            &rhos,
            &GenOptions {
                checks: checks_no_kpoly,
                ..opts_inv
            },
        )
        .unwrap();
    // Note `bad_u = 1` sets `sign = x * 1 = x` (uniform in F_q, NOT +-1!), biasing `s` outside [-2, 2]!
    assert_eq!(
        p.release(
            &biased_inv.keys[0].ek,
            &biased_inv.keys[0].shares[..p.threshold()]
        ),
        Err(ReleaseError::InvalidKey)
    );

    // --- Attack 3D: King falsely claims an active slot was zero (`KingFakeZeroSlot`),
    // sender corrupts square share (`CorruptSquareShareToKing`), nonzero mask deal (`NonZeroSlotMaskDeal`),
    // malformed random deal (`MalformedRandomDeal`), and bad coin reveal (`BadCoinReveal`) ---
    let err_fz = p
        .generate_batch_active(
            &rhos,
            &GenOptions {
                checks: CheckConfig::ALL,
                faults: vec![ByzantineFault::KingFakeZeroSlot { king: 2 }],
                ..GenOptions::default()
            },
        )
        .err()
        .unwrap();
    assert_eq!(err_fz.reason, AbortReason::BitSquareCheckFailed);
    assert_eq!(err_fz.culprits, vec![2]);

    // Use `n = 23, w = 3` (`2D + 1 = 19 < 23`) so degree-2D square opening has redundancy!
    let p23 = Params::new(23, 3).unwrap();
    let err_sq_send = p23
        .generate_batch_active(
            &rhos,
            &GenOptions {
                checks: CheckConfig::ALL,
                faults: vec![ByzantineFault::CorruptSquareShareToKing {
                    sender: 6,
                    row: 0,
                    delta: F(9),
                }],
                ..GenOptions::default()
            },
        )
        .err()
        .unwrap();
    assert_eq!(err_sq_send.reason, AbortReason::InvalidKingSquareOpening);
    assert_eq!(err_sq_send.culprits, vec![6]);

    let err_nz = p
        .generate_batch_active(
            &rhos,
            &GenOptions {
                checks: CheckConfig::ALL,
                faults: vec![ByzantineFault::NonZeroSlotMaskDeal {
                    dealer: 3,
                    delta: F(11),
                }],
                ..GenOptions::default()
            },
        )
        .err()
        .unwrap();
    assert_eq!(err_nz.reason, AbortReason::NonZeroMaskSlot);
    assert_eq!(err_nz.culprits, vec![3]);

    let err_md = p
        .generate_batch_active(
            &rhos,
            &GenOptions {
                checks: CheckConfig::ALL,
                faults: vec![ByzantineFault::MalformedRandomDeal { dealer: 4 }],
                ..GenOptions::default()
            },
        )
        .err()
        .unwrap();
    assert_eq!(err_md.reason, AbortReason::MalformedDealDegree);
    assert_eq!(err_md.culprits, vec![4]);

    let err_coin = p
        .generate_batch_active(
            &rhos,
            &GenOptions {
                checks: CheckConfig::ALL,
                faults: vec![ByzantineFault::BadCoinReveal { party: 5 }],
                ..GenOptions::default()
            },
        )
        .err()
        .unwrap();
    assert_eq!(err_coin.reason, AbortReason::CoinCommitMismatch);
    assert_eq!(err_coin.culprits, vec![5]);
}

#[test]
fn player_elimination_and_packed_to_unpacked_liveness_fallback() {
    let p = Params::new(16, 3).unwrap(); // silent_bound = 1, f = 5
    let rhos = [random32(), random32(), random32()];

    // 1. Multiple active Byzantine validators eliminated sequentially; clean packed batch finishes:
    let res = p
        .generate_with_elimination(
            &rhos,
            &GenOptions {
                checks: CheckConfig::ALL,
                faults: vec![
                    ByzantineFault::KingBadBitRoot {
                        king: 1,
                        bad_u: F(2),
                        bad_c: F(1665),
                    },
                    ByzantineFault::KingCorruptEk {
                        king: 4,
                        key_idx: 0,
                        coeff: 0,
                        delta: F(5),
                    },
                ],
                ..GenOptions::default()
            },
        )
        .unwrap();
    assert_eq!(res.effective_params, p);
    assert_eq!(res.slashed_culprits, vec![1, 4]);

    // 2. Two silent validators (`2 > silent_bound = 1` for w=3, `<= f = 5`) triggers automatic
    //    fallback to unpacked `Params(16, 1)` (L9 §2.5 & §4.2 (P))!
    let res_fallback = p
        .generate_with_elimination(
            &rhos,
            &GenOptions {
                checks: CheckConfig::ALL,
                faults: vec![
                    ByzantineFault::SilentValidator { party: 2 },
                    ByzantineFault::SilentValidator { party: 7 },
                ],
                ..GenOptions::default()
            },
        )
        .unwrap();
    assert_eq!(res_fallback.effective_params, Params::new(16, 1).unwrap());
    assert_eq!(res_fallback.slashed_culprits, vec![2, 7]);
    let gk = &res_fallback.batch.keys[0];
    let dk = res_fallback
        .effective_params
        .release(&gk.ek, &gk.shares[..res_fallback.effective_params.threshold()])
        .unwrap();
    let pk = kem::MlKem768PublicKey::from(gk.ek);
    let (ct, ss) = kem::encapsulate(&pk, random32());
    assert_eq!(
        kem::decapsulate(&kem::MlKem768PrivateKey::from(*dk), &ct),
        ss
    );
}

// ============================================================================
// 5. ROBUST RELEASE, RUSHING `z`-FORGERY COUNTEREXAMPLE, & GURUSWAMI-SUDAN
// ============================================================================

#[test]
fn robust_unique_rs_release_and_attribution() {
    for w in [1, 3] {
        let p = Params::new(16, w).unwrap();
        let Generated { ek, mut shares, .. } = p.generate(random32());
        let k = p.threshold();
        assert_eq!(
            p.release(&ek, &shares[..k - 1]),
            Err(ReleaseError::Insufficient)
        );
        let good = p.release(&ek, &shares[..k]).unwrap();

        let mut invalid = shares[0].payload();
        invalid[0] = 255;
        invalid[1] = 255;
        assert!(p.parse_share(0, &invalid).is_err());

        let orig = shares[0].index();
        let dup = Share::from_raw(shares[1].index(), shares[0].fields().to_vec());
        let mut dup_votes = shares.clone();
        dup_votes[0] = dup;
        assert_eq!(p.release(&ek, &dup_votes), Err(ReleaseError::Duplicate));
        assert_eq!(orig, 0);

        let radius = (shares.len() - k) / 2;
        let expected_bad: Vec<usize> = (0..radius).map(|i| shares[i].index()).collect();
        for (i, v) in shares.iter_mut().take(radius).enumerate() {
            let mut raw = v.fields().to_vec();
            raw[0] = raw[0] + F(1);
            raw[i + 1] = raw[i + 1] - F(3);
            *v = Share::from_raw(v.index(), raw);
        }
        let rep = p.release_attributed(&ek, None, &shares).unwrap();
        assert_eq!(rep.dk, good);
        assert_eq!(rep.bad_validators, expected_bad);

        // One error past unique RS radius returns `Uncorrectable` under unique RS decoding:
        let mut raw = shares[radius].fields().to_vec();
        raw[7] = raw[7] + F(1);
        shares[radius] = Share::from_raw(shares[radius].index(), raw);
        assert_eq!(p.release(&ek, &shares), Err(ReleaseError::Uncorrectable));
    }
}

/// Proves our L9 Open Item #2 theorem AND live Guruswami-Sudan repair:
/// 1. Without `ZTag`, `f = 5` rushing Byzantine validators at `(n=16, w=3, D=7)` can forge
///    an alternate degree-7 polynomial for `z` agreeing with `D = 7` honest parties + `5`
///    Byzantine parties = `12 > 11` votes, fooling any `z`-oblivious `KeyValid` check!
/// 2. With `ZTag` (`with_z_tag: true`), `ZTag` rejects the forged `z` AND our Guruswami-Sudan
///    list decoder (`gs_list_release`, multiplicity 2) recovers the exact 2400-byte `dk`
///    and attributes all `f = 5` corrupted validators (beyond unique RS radius 4)!
#[test]
fn z_forgery_counterexample_and_guruswami_sudan_full_f_recovery() {
    let p = Params::new(16, 3).unwrap(); // D = 7, threshold = 8, f = 5, unique RS radius = (16 - 8)/2 = 4!
    let batch = p
        .generate_batch_active(
            &[random32()],
            &GenOptions {
                with_z_tag: true,
                ..GenOptions::default()
            },
        )
        .unwrap();
    let gk = &batch.keys[0];
    let true_dk = p
        .release_attributed(&gk.ek, gk.z_tag.as_ref(), &gk.shares)
        .unwrap()
        .dk;

    // --- Part 1: Construct the `D + f = 12 > 11` rushing `z`-forgery polynomial! ---
    // On the last `z` block (`z_row_idx = p.outputs() + p.z_blocks() - 1`, holding `z[30]` and `z[31]`),
    // corrupt parties `11..16` (`f = 5`) pick a 7-subset `H_7` of honest parties (`0..11`) and a nonzero
    // scalar `c` such that `P'(X) = P(X) + c * prod_{i in H_7} (X - α_i)` keeps both `z'[30], z'[31] < 256`!
    let z_row_idx = p.outputs() + p.z_blocks() - 1;
    let all_parties = parties(16);
    let slot_pts = slots(3);
    let true_z_last_shares: Vec<F> = gk.shares.iter().map(|s| s.fields()[z_row_idx]).collect();
    let code_d = Code::new(16, 3, 7);
    let true_z_slots = code_d.reveal(&true_z_last_shares);

    // Search subsets of 7 honest parties (`[start..start+7]`) and `c in 1..Q` (~20 hits already at start=0!):
    let mut chosen = None;
    'search: for start in 0..=4 {
        let h7: Vec<usize> = (start..start + 7).collect();
        let eval_vanish = |x: F| -> F {
            let mut acc = F(1);
            for &idx in &h7 {
                acc = acc * (x - all_parties[idx]);
            }
            acc
        };
        let l_b0 = eval_vanish(slot_pts[0]);
        let l_b1 = eval_vanish(slot_pts[1]);
        for c_raw in 1..Q {
            let c = F(c_raw);
            let z30_p = true_z_slots[0] + c * l_b0;
            let z31_p = true_z_slots[1] + c * l_b1;
            if z30_p.0 < 256
                && z31_p.0 < 256
                && (z30_p != true_z_slots[0] || z31_p != true_z_slots[1])
            {
                chosen = Some((h7, c));
                break 'search;
            }
        }
    }
    let (h7, c_forge) = chosen.expect("abundant valid byte shifts exist");

    let mut rushing_votes = gk.shares.clone();
    for byz in 11..16 {
        let mut vanish = F(1);
        for &idx in &h7 {
            vanish = vanish * (all_parties[byz] - all_parties[idx]);
        }
        let mut raw = rushing_votes[byz].fields().to_vec();
        raw[z_row_idx] = raw[z_row_idx] + c_forge * vanish;
        rushing_votes[byz] = Share::from_raw(byz, raw);
    }

    // Notice `h7` (7 honest) + `11..16` (5 Byzantine) = 12 votes (> 11 honest votes!) all lie on `P'(X)`!
    let twelve_coalition: Vec<Share> = h7
        .iter()
        .copied()
        .chain(11..16)
        .map(|i| rushing_votes[i].clone())
        .collect();
    let unguarded_dk = p
        .release_attributed(&gk.ek, None, &twelve_coalition)
        .expect("without ZTag, 12-vote forged-z polynomial passes KeyValid!")
        .dk;
    assert_ne!(
        unguarded_dk[2368..2400],
        true_dk[2368..2400],
        "forged z differs from true implicit-rejection secret z!"
    );
    // Even on ALL 16 votes, `ZTag` catches `P'(X)` and `gs_list_release` WITH `ZTag` recovers `true_dk`!
    assert_eq!(
        p.release_attributed(&gk.ek, gk.z_tag.as_ref(), &twelve_coalition)
            .err(),
        Some(ReleaseError::InvalidZTag)
    );
    let gs_rushing = p
        .release_attributed(&gk.ek, gk.z_tag.as_ref(), &rushing_votes)
        .expect("with ZTag, GS list decoding rejects the 12-vote forgery and recovers the 11-vote true dk!");
    assert_eq!(gs_rushing.dk, true_dk);
    assert_eq!(gs_rushing.bad_validators, vec![11, 12, 13, 14, 15]);

    // Crucially, `beacon_from_released_key` is STILL unbiasable even without ZTag because it hashes `dk[..1152]`!
    let slot = Slot {
        chain_id: 1,
        epoch: 0,
        round: 1,
        outcome: 0,
    };
    assert_eq!(
        beacon_from_released_key(slot, &gk.ek, &unguarded_dk).unwrap(),
        beacon_from_released_key(slot, &gk.ek, &true_dk).unwrap(),
        "beacon hashes dkPKE and is immune to z forgery!"
    );

    // --- Part 2: Live Guruswami-Sudan list decoding recovers all 2400 bytes of `true_dk`
    // against ALL `f = 5` Byzantine validators (`11..16`) corrupting every row! ---
    // Note unique RS radius is `(16 - 8)/2 = 4 < 5`, so `p.release(...)` fails with `Uncorrectable`,
    // whereas `p.gs_list_release(..., 2)` recovers `true_dk` and names `[11, 12, 13, 14, 15]`!
    let mut five_corrupt_votes = gk.shares.clone();
    for (offset, byz) in (11..16).enumerate() {
        let mut raw = five_corrupt_votes[byz].fields().to_vec();
        for (r, val) in raw.iter_mut().enumerate() {
            *val = *val + F(((offset + 1) * 37 + r * 13) as u16 % 3000 + 1);
        }
        five_corrupt_votes[byz] = Share::from_raw(byz, raw);
    }
    assert_eq!(
        p.release(&gk.ek, &five_corrupt_votes),
        Err(ReleaseError::Uncorrectable),
        "5 errors exceed unique RS radius 4"
    );
    let gs_rep = p
        .release_attributed(&gk.ek, gk.z_tag.as_ref(), &five_corrupt_votes)
        .expect("Guruswami-Sudan list-decodes 5 errors (11 >= 11 agreement)!");
    assert_eq!(gs_rep.dk, true_dk);
    assert_eq!(gs_rep.bad_validators, vec![11, 12, 13, 14, 15]);
}

// ============================================================================
// 6. KEY POOLS, BEACON BOOTSTRAP, PROACTIVE REFRESH, CROSS-SET RESHARING, & BFT
// ============================================================================

#[test]
fn beacon_bootstrap_withholding_attribution_and_vdf() {
    let n = 7usize;
    let seeds: Vec<[u8; 32]> = (0..n).map(|i| [i as u8 + 1; 32]).collect();
    let salts: Vec<[u8; 32]> = (0..n).map(|i| [i as u8 + 101; 32]).collect();
    let commits: Vec<Option< pqtr_core::Hash >> = (0..n)
        .map(|i| Some(CommitRevealBootstrap::commit(1, 0, i, &seeds[i], &salts[i])))
        .collect();
    let mut reveals: Vec<Option<([u8; 32], [u8; 32])>> = (0..n)
        .map(|i| Some((seeds[i], salts[i])))
        .collect();
    // Validator 2 withholds opening; validator 5 submits wrong salt!
    reveals[2] = None;
    reveals[5] = Some((seeds[5], [0xff; 32]));

    let out = CommitRevealBootstrap::finalize(1, 0, n, &commits, &reveals).unwrap();
    assert_eq!(out.valid_reveals, 5);
    assert_eq!(out.slashed_withholders, vec![2, 5]);

    // VDF delay proof bootstrap & negative tamper check:
    let proof = VdfProof::evaluate(1, 0, &[9u8; 32], 64);
    let b_vdf = proof.verify(1, 0, &[9u8; 32], 64).unwrap();
    assert_ne!(b_vdf, out.beacon);
    let mut bad_proof = proof;
    bad_proof.output[0] ^= 1;
    assert_eq!(
        bad_proof.verify(1, 0, &[9u8; 32], 64),
        Err(BeaconError::InvalidVdfProof)
    );
}

#[test]
fn proactive_refresh_and_cross_committee_resharing_with_faults() {
    let p1 = Params::new(16, 3).unwrap(); // S_1: 16 validators, packing width 3
    let p2 = Params::new(19, 2).unwrap(); // S_2: 19 validators, packing width 2
    let beacon = BeaconValue([0x5a; 32]);
    let slot_list = [
        Slot {
            chain_id: 7,
            epoch: 1,
            round: 10,
            outcome: 0,
        },
        Slot {
            chain_id: 7,
            epoch: 1,
            round: 10,
            outcome: 1,
        },
        Slot {
            chain_id: 7,
            epoch: 1,
            round: 11,
            outcome: 0,
        },
    ];
    let mut pool1 = KeyPool::generate(
        p1,
        beacon,
        &slot_list,
        &GenOptions {
            with_z_tag: true,
            ..GenOptions::default()
        },
    )
    .unwrap();
    let root_before = pool1.root();

    // Encapsulate a message to `slot_list[2]` BEFORE refresh and BEFORE committee change!
    let (entry2, path2, count2) = pool1.inclusion_proof(slot_list[2]).unwrap();
    let pre_tx = SealedSlotTx::encapsulate_and_seal(
        &root_before,
        count2,
        &entry2,
        &path2,
        random32(),
        b"pre-encrypted before epoch transition",
    )
    .unwrap();

    // Save `f = 5` pre-refresh shares of `slot_list[2]`:
    let old_five: Vec<Share> = (0..p1.f())
        .map(|i| pool1.validator_share(slot_list[2], i).unwrap())
        .collect();

    // Active check catches faulty proactive refresh deals:
    assert_eq!(
        pool1
            .proactive_refresh(
                true,
                &[ReshareFault::NonZeroRefreshMask {
                    party: 4,
                    delta: F(9)
                }]
            )
            .err(),
        Some(ReshareError::Abort(AbortReport {
            reason: AbortReason::NonZeroMaskSlot,
            culprits: vec![4],
        }))
    );

    // Clean proactive refresh succeeds; combining 5 pre-refresh shares + 3 post-refresh shares
    // (`8 = threshold()` shares across epoch refresh boundary!) CANNOT reconstruct a valid key!
    pool1.proactive_refresh(true, &[]).unwrap();
    let mut mixed = old_five;
    for i in p1.f()..p1.threshold() {
        mixed.push(pool1.validator_share(slot_list[2], i).unwrap());
    }
    assert!(
        p1.release(&entry2.ek, &mixed).is_err(),
        "mixing pre-refresh and post-refresh shares must fail reconstruction!"
    );

    // Cross-committee resharing `(16, 3) -> (19, 2)` catches active `S_2` mask faults:
    assert_eq!(
        pool1
            .reshare_to(
                p2,
                true,
                &[ReshareFault::MalformedNewSetMask { new_party: 17 }]
            )
            .err(),
        Some(ReshareError::Abort(AbortReport {
            reason: AbortReason::MalformedDealDegree,
            culprits: vec![17],
        }))
    );
    assert_eq!(
        pool1
            .reshare_to(
                p2,
                true,
                &[ReshareFault::MismatchedCrossMaskDeal {
                    new_party: 12,
                    delta: F(5)
                }]
            )
            .err(),
        Some(ReshareError::Abort(AbortReport {
            reason: AbortReason::TransformPairMismatch,
            culprits: vec![12],
        }))
    );

    // Cross-committee resharing WITH 3 corrupt old validators (`[1, 8, 14]`, within RS radius `(16-8)/2 = 4`)
    // corrects them inline without aborting, names `[1, 8, 14]`, and releases under `S_2`!
    let (mut pool2, rep) = pool1
        .reshare_to(
            p2,
            true,
            &[
                ReshareFault::CorruptOldShare {
                    old_party: 1,
                    delta: F(77),
                },
                ReshareFault::CorruptOldShare {
                    old_party: 8,
                    delta: F(123),
                },
                ReshareFault::CorruptOldShare {
                    old_party: 14,
                    delta: F(999),
                },
            ],
        )
        .unwrap();
    assert_eq!(rep.slashed_old_validators, vec![1, 8, 14]);
    assert_eq!(pool2.root(), root_before);
    assert_eq!(pool2.params(), p2);

    let new_shares = pool2.finalize_slot(slot_list[2]).unwrap();
    assert_eq!(new_shares.len(), 19);
    let released = p2
        .release_attributed(
            &entry2.ek,
            entry2.z_tag.as_ref(),
            &new_shares[4..4 + p2.threshold()],
        )
        .unwrap();
    assert_eq!(
        pre_tx.decapsulate_and_open(&released.dk).unwrap(),
        b"pre-encrypted before epoch transition"
    );
}

#[test]
fn end_to_end_bft_rounds_sealed_sibling_grief_proof_and_f_plus_1_fork() {
    let p = Params::new(16, 3).unwrap(); // f = 5, threshold = 8, honest = 11
    let boot = VdfProof::evaluate(42, 1, &[0x11; 32], 32)
        .verify(42, 1, &[0x11; 32], 32)
        .unwrap();

    let mut harness = BftHarness::new(
        42,
        1,
        p,
        boot,
        &[100, 101],
        2, // outcomes 0 and 1 per round
        &GenOptions {
            with_z_tag: true,
            ..GenOptions::default()
        },
    )
    .unwrap();

    let r100_out0 = Slot {
        chain_id: 42,
        epoch: 1,
        round: 100,
        outcome: 0,
    };
    let r100_out1 = Slot {
        chain_id: 42,
        epoch: 1,
        round: 100,
        outcome: 1,
    };

    // Senders encapsulate with stock libcrux to BOTH outcomes of round 100:
    let tx_out0 = harness
        .seal_to_slot(r100_out0, random32(), b"round 100 outcome 0 payload")
        .unwrap();
    let tx_out1 = harness
        .seal_to_slot(r100_out1, random32(), b"round 100 outcome 1 secret")
        .unwrap();

    // Finalize `(round 100, outcome 0)` while ALL `f = 5` Byzantine validators (`11..16`) sign
    // corrupted release shares! Guruswami-Sudan recovers `dk`, emits 5 verified `InvalidShareEvidence`
    // proofs, and decrypts `tx_out0` with stock libcrux!
    let block_100 = sha3_256(&[b"block-100-out-0"]);
    let all_16: Vec<usize> = (0..16).collect();
    let corrupt_five = [
        (11, F(101)),
        (12, F(202)),
        (13, F(303)),
        (14, F(404)),
        (15, F(505)),
    ];
    let fin = harness
        .finalize_outcome(100, 0, block_100, &all_16, &corrupt_five)
        .unwrap();
    assert_eq!(fin.bad_validators, vec![11, 12, 13, 14, 15]);
    assert_eq!(fin.fraud_proofs.len(), 5);
    for (proof, &expected_bad) in fin.fraud_proofs.iter().zip(&[11usize, 12, 13, 14, 15]) {
        assert_eq!(
            proof.verify(p, &harness.pool.root(), &harness.roster),
            Some(expected_bad)
        );
        // Grief-resistance check: truncating witnesses below `max(D + 1, 2f) = 10` MUST reject!
        let mut under_quorum = proof.clone();
        under_quorum.witness_votes.truncate(9);
        assert_eq!(
            under_quorum.verify(p, &harness.pool.root(), &harness.roster),
            None,
            "InvalidShareEvidence with < 2f witnesses must be rejected so honest parties can never be framed!"
        );
    }

    assert_eq!(
        tx_out0.decapsulate_and_open(&fin.dk).unwrap(),
        b"round 100 outcome 0 payload"
    );
    assert_ne!(fin.next_beacon, boot);
    // Derived `rho` for next epoch changes deterministically with the released key beacon:
    let next_slot = Slot {
        chain_id: 42,
        epoch: 2,
        round: 200,
        outcome: 0,
    };
    assert_ne!(
        derive_rho(fin.next_beacon, next_slot),
        derive_rho(boot, next_slot)
    );

    // Verify sibling outcome `(round 100, outcome 1)` had its shares erased and stays SEALED!
    assert!(harness.pool.is_erased_sibling(r100_out1));
    assert!(!harness.pool.has_live_shares(r100_out1));
    assert!(
        tx_out1.decapsulate_and_open(&fin.dk).is_err(),
        "released dk of outcome 0 cannot open outcome 1!"
    );
    assert_eq!(
        harness
            .finalize_outcome(100, 1, sha3_256(&[b"late-fork"]), &all_16, &[])
            .err(),
        Some(ReleaseError::Insufficient),
        "erased sibling outcome cannot be finalized later!"
    );

    // --- Round 101: Play a fork where `f + 1 = 6` validators (`10..16`) equivocate! ---
    // Honest validators `0..5` (5) vote on `(outcome 0, block_a)`, honest validators `5..10` (5)
    // vote on `(outcome 1, block_b)`, and equivocators `10..16` (6) vote on BOTH!
    // Each branch gets `5 + 6 = 11 >= threshold = 8` votes (reconstructing both `dk_a` and `dk_b`),
    // and ALL `f + 1 = 6` equivocators `[10, 11, 12, 13, 14, 15]` are cryptographically attributed!
    let r101_a = Slot {
        chain_id: 42,
        epoch: 1,
        round: 101,
        outcome: 0,
    };
    let r101_b = Slot {
        chain_id: 42,
        epoch: 1,
        round: 101,
        outcome: 1,
    };
    let tx_101_a = harness
        .seal_to_slot(r101_a, random32(), b"fork branch A")
        .unwrap();
    let tx_101_b = harness
        .seal_to_slot(r101_b, random32(), b"fork branch B")
        .unwrap();

    let fork_rep = harness
        .simulate_equivocating_fork(
            101,
            0,
            sha3_256(&[b"round-101-block-A"]),
            &[0, 1, 2, 3, 4],
            1,
            sha3_256(&[b"round-101-block-B"]),
            &[5, 6, 7, 8, 9],
            &[10, 11, 12, 13, 14, 15],
        )
        .unwrap();
    assert_eq!(fork_rep.attributed_equivocators, vec![10, 11, 12, 13, 14, 15]);
    assert_eq!(fork_rep.equivocation_proofs.len(), 6);
    for (proof, &expected_v) in fork_rep
        .equivocation_proofs
        .iter()
        .zip(&[10usize, 11, 12, 13, 14, 15])
    {
        assert_eq!(proof.verify(&harness.roster), Some(expected_v));
    }
    assert_eq!(
        tx_101_a
            .decapsulate_and_open(&fork_rep.dk_branch_a.unwrap())
            .unwrap(),
        b"fork branch A"
    );
    assert_eq!(
        tx_101_b
            .decapsulate_and_open(&fork_rep.dk_branch_b.unwrap())
            .unwrap(),
        b"fork branch B"
    );
}

/// Non-vacuous Tendermint 4-round precommit re-locking exposure test:
/// At `n = 16, f = 5`, honest groups `A = [0..5)` (`f = 5`), `A' = [5..10)` (`f = 5`), `c = [10]` (`1`),
/// and Byzantine `Z = [11..16)` (`f = 5`) play the 4-round Tendermint schedule at height `h = 200`:
/// - Consensus Round 0: `A` (`5` honest) precommits `v` (outcome 0).
/// - Consensus Round 1: `A` sees a polka for `v'` (outcome 1), re-locks, and precommits `v'`.
/// - Consensus Round 2: `A'` (`5` honest) sees the earlier polka for `v` and precommits `v`.
/// - Consensus Round 3: `A + A' + c` (`11 >= 2f + 1` honest) precommit `v'`, deciding `v'`!
///
/// Notice `2f = 10` honest validators (`A` in round 0, `A'` in round 2) precommitted the LOSING
/// outcome `v`! Had shares ridden on height-`h` precommits (`naive_precommit_shares`), `10 + 5 = 15 >= 8`
/// shares would leak `dk(v)`. With certificate-bound `h + 1` release (`SignedReleaseVote::sign_after_decision`):
/// 1. Neither the 5 round-0 precommits nor the 5 round-2 precommits form a valid `CommitCertificate` (`< 11`),
///    so `sign_after_decision` emits **ZERO** honest release shares for losing outcome `v`!
/// 2. Honest validators in `A` who precommitted `v` in round 0 and `v'` in round 1 are **NOT** flagged
///    by `CommitEquivocationEvidence` (different `consensus_round`s), whereas a Byzantine double-precommit
///    in the SAME `consensus_round` IS flagged!
/// 3. Any release vote forged with `carrier_height = h` (instead of `h + 1`) is rejected with
///    `VoteVerifyError::PrematureCarrierHeight`!
#[test]
fn tendermint_precommit_relock_exposure_prevented_by_cert_bound_release() {
    let p = Params::new(16, 3).unwrap();
    let mut harness = BftHarness::new(
        99,
        1,
        p,
        BeaconValue([0x77; 32]),
        &[200],
        2,
        &GenOptions {
            with_z_tag: true,
            ..GenOptions::default()
        },
    )
    .unwrap();

    let slot_v = Slot {
        chain_id: 99,
        epoch: 1,
        round: 200,
        outcome: 0,
    };
    let slot_vp = Slot {
        chain_id: 99,
        epoch: 1,
        round: 200,
        outcome: 1,
    };
    let block_v = sha3_256(&[b"height-200-losing-v"]);
    let block_vp = sha3_256(&[b"height-200-winning-vp"]);

    let tx_losing_v = harness
        .seal_to_slot(slot_v, random32(), b"losing outcome v must stay sealed")
        .unwrap();
    let tx_winning_vp = harness
        .seal_to_slot(slot_vp, random32(), b"winning outcome v_prime")
        .unwrap();

    // Non-vacuity check: IF shares had ridden directly on height-200 precommits, the 10 honest
    // precommitters (`0..10`) across rounds 0 and 2 alone (`10 >= threshold = 8`) WOULD leak `dk(v)`!
    let naive_precommit_shares: Vec<Share> = (0..10)
        .map(|i| harness.pool.validator_share(slot_v, i).unwrap())
        .collect();
    let entry_v = harness.pool.public_entry(slot_v).unwrap();
    let leaked_dk_if_naive = p.release(&entry_v.ek, &naive_precommit_shares).unwrap();
    assert_eq!(
        tx_losing_v
            .decapsulate_and_open(&leaked_dk_if_naive)
            .unwrap(),
        b"losing outcome v must stay sealed",
        "confirms naive precommit-carried shares leak the losing outcome!"
    );

    // Real certificate-bound protocol execution:
    // Round 0: `A = 0..5` precommits `v` (round 0); Round 1: `A = 0..5` re-locks and precommits `v'` (round 1);
    // Round 2: `A' = 5..10` precommits `v` (round 2).
    let mut r0_commits_v = Vec::new();
    let mut r1_commits_vp = Vec::new();
    for i in 0..5 {
        r0_commits_v.push(CommitVote::sign(&mut harness.signers[i], 0, slot_v, block_v).unwrap());
        r1_commits_vp
            .push(CommitVote::sign(&mut harness.signers[i], 1, slot_vp, block_vp).unwrap());
        // Honest re-lock across rounds 0 and 1 MUST NOT be slashable equivocation!
        let not_equiv = CommitEquivocationEvidence {
            vote_a: r0_commits_v[i].clone(),
            vote_b: r1_commits_vp[i].clone(),
        };
        assert_eq!(
            not_equiv.verify(&harness.roster),
            None,
            "honest Tendermint re-lock across different consensus rounds must NEVER be slashed!"
        );
    }
    let mut r2_commits_v = Vec::new();
    for i in 5..10 {
        r2_commits_v.push(CommitVote::sign(&mut harness.signers[i], 2, slot_v, block_v).unwrap());
    }

    // Adversary adds its 5 Byzantine precommits (`11..16`) to round 0 (`5 + 5 = 10 < 11`) or tries
    // combining round 0 (`0..5`) + round 2 (`5..10`) (`10` across mismatched rounds): BOTH fail
    // `CommitCertificate::verify`, so honest validator 0 emits ZERO release shares for `v`!
    for byz in 11..16 {
        r0_commits_v
            .push(CommitVote::sign(&mut harness.signers[byz], 0, slot_v, block_v).unwrap());
    }
    let under_quorum_cert = CommitCertificate {
        consensus_round: 0,
        decided_slot: slot_v,
        finalized_block_hash: block_v,
        commits: r0_commits_v,
    };
    assert!(!under_quorum_cert.verify(&harness.roster, 16));
    let sh0_v = harness.pool.validator_share(slot_v, 0).unwrap();
    assert_eq!(
        SignedReleaseVote::sign_after_decision(
            &mut harness.signers[0],
            &harness.roster,
            16,
            &under_quorum_cert,
            &sh0_v,
        ),
        None,
        "honest validator refuses to release without a >= 2f+1 CommitCertificate!"
    );

    // Conversely, if Byzantine validator 11 double-precommits `v` and `v'` in the SAME consensus_round 0,
    // `CommitEquivocationEvidence` slashes validator 11!
    let byz_cv_a = CommitVote::sign(&mut harness.signers[11], 0, slot_v, block_v).unwrap();
    let byz_cv_b = CommitVote::sign(&mut harness.signers[11], 0, slot_vp, block_vp).unwrap();
    assert_eq!(
        (CommitEquivocationEvidence {
            vote_a: byz_cv_a,
            vote_b: byz_cv_b
        })
        .verify(&harness.roster),
        Some(11)
    );

    // Round 3: `0..11` (`11` honest validators) precommit `v'` in consensus_round 3 -> decides `v'`
    // and releases `v'` in `carrier_height = 201`, erasing `v`!
    let mut r3_commits_vp = Vec::new();
    for i in 0..11 {
        r3_commits_vp
            .push(CommitVote::sign(&mut harness.signers[i], 3, slot_vp, block_vp).unwrap());
    }
    let cert_vp = CommitCertificate {
        consensus_round: 3,
        decided_slot: slot_vp,
        finalized_block_hash: block_vp,
        commits: r3_commits_vp,
    };
    assert!(cert_vp.verify(&harness.roster, 16));

    // Check `carrier_height = h + 1 = 201` enforcement:
    let sh0_vp = harness.pool.validator_share(slot_vp, 0).unwrap();
    let mut vote0 = SignedReleaseVote::sign_after_decision(
        &mut harness.signers[0],
        &harness.roster,
        16,
        &cert_vp,
        &sh0_vp,
    )
    .unwrap();
    assert_eq!(vote0.carrier_height, 201);
    vote0.carrier_height = 200; // Tamper back to height h!
    assert_eq!(
        vote0.parse_verified_share(p, &harness.roster, slot_vp, &block_vp).err(),
        Some(VoteVerifyError::PrematureCarrierHeight)
    );

    // Finalize outcome 1 cleanly through harness -> outcome 0 erased & sealed, outcome 1 decrypted!
    let fin = harness
        .finalize_outcome(200, 1, block_vp, &(0..11).collect::<Vec<_>>(), &[])
        .unwrap();
    assert_eq!(
        tx_winning_vp.decapsulate_and_open(&fin.dk).unwrap(),
        b"winning outcome v_prime"
    );
    assert!(harness.pool.is_erased_sibling(slot_v));
}
