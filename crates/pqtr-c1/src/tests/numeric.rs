//! Parameter-level checks: decryption noise under worst-case dealers (R-13), the hint bound
//! (R-14), and the NTRU trapdoor object the security reduction needs (R-12).

use super::algebra::central_keygen;
use crate::gauss::{GaussianSampler, ShakeRng};
use crate::ibe::{self, IdentityKey};
use crate::params::{C1Params, KEM_MSG_BITS, Setup};
use crate::ring::{Poly, RingCtx};
use crate::shamir::ShamirCtx;
use crate::sim::{default_threads, par_map_mut};
use crate::v3s::{self, Cheat, SessionId, SessionKind, Shape, V3sSpec};
use num_bigint::BigInt;
use num_integer::Integer;
use num_traits::{One, Signed as _, ToPrimitive, Zero};

type C = (f64, f64);

fn cmul(a: C, b: C) -> C {
    (a.0 * b.0 - a.1 * b.1, a.0 * b.1 + a.1 * b.0)
}

/// In-place radix-2 FFT; `inverse` conjugates the roots (no scaling).
fn fft_in_place(a: &mut [C], inverse: bool) {
    let n = a.len();
    let bits = n.trailing_zeros();
    for i in 0..n {
        let j = if bits == 0 {
            0
        } else {
            i.reverse_bits() >> (usize::BITS - bits)
        };
        if i < j {
            a.swap(i, j);
        }
    }
    let sign = if inverse { -1.0 } else { 1.0 };
    let mut len = 2;
    while len <= n {
        let ang = sign * 2.0 * std::f64::consts::PI / len as f64;
        let wl = (ang.cos(), ang.sin());
        for start in (0..n).step_by(len) {
            let mut w = (1.0, 0.0);
            for k in 0..len / 2 {
                let u = a[start + k];
                let v = cmul(a[start + k + len / 2], w);
                a[start + k] = (u.0 + v.0, u.1 + v.1);
                a[start + k + len / 2] = (u.0 - v.0, u.1 - v.1);
                w = cmul(w, wl);
            }
        }
        len <<= 1;
    }
}

/// Values of `a` at the roots of `X^m + 1`: `exp(i pi (2j + 1) / m)`.
fn embed(a: &[f64]) -> Vec<C> {
    let m = a.len();
    let mut v: Vec<C> = a
        .iter()
        .enumerate()
        .map(|(k, &x)| {
            let ang = std::f64::consts::PI * k as f64 / m as f64;
            (x * ang.cos(), x * ang.sin())
        })
        .collect();
    fft_in_place(&mut v, false);
    v
}

fn unembed(mut v: Vec<C>) -> Vec<f64> {
    let m = v.len();
    fft_in_place(&mut v, true);
    v.iter()
        .enumerate()
        .map(|(k, &z)| {
            let ang = -std::f64::consts::PI * k as f64 / m as f64;
            cmul(z, (ang.cos(), ang.sin())).0 / m as f64
        })
        .collect()
}

fn env_log2(name: &str, default: u32) -> u32 {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

// ------------------------------------------------------------------ R-13

/// The largest flat secret (as a multiple of the honest norm `sigma sqrt(N)`) that a dealer
/// gets past the V3S check with zero blinding, trying each size `tries` times.
fn largest_accepted_slack(block: &V3sSpec, q: u64, tries: usize) -> f64 {
    let shamir = ShamirCtx::new(q, 4);
    let session = SessionId {
        kind: SessionKind::Prep,
        chain: 1,
        epoch: 0,
        pool: 77,
    };
    let ys = vec![vec![0u64; block.rows]];
    let cheat = Cheat {
        blindings: Some(&ys),
        ..Cheat::default()
    };
    let blocks = [*block];
    let shape = Shape {
        session: &session,
        blocks: &blocks,
        masked: v3s::masked_combinations(
            4,
            block.degree,
            q,
            block.dim + block.rows,
            v3s::COMBINATION_TAIL_BITS,
        ),
        projected: v3s::PROJECTED,
    };
    let mut best = 0.0;
    let mut slack = 3.0;
    while slack < 9.0 {
        let amp = (slack * block.sigma_deal) as i64;
        let secret: Vec<u64> = (0..block.dim)
            .map(|i| {
                shamir
                    .m
                    .from_centered(if (i * 7 + 3) % 5 < 2 { -amp } else { amp })
            })
            .collect();
        let secrets = vec![secret];
        let accepted = (0..tries).any(|t| {
            let mut rng =
                ShakeRng::from_parts(&[b"slack", &slack.to_le_bytes(), &(t as u64).to_le_bytes()]);
            let (proof, _) = v3s::deal_cheating(&shape, &shamir, 0, &secrets, &cheat, &mut rng);
            v3s::verify_public(shamir.m, &shape, &proof).is_ok()
        });
        if accepted {
            best = slack;
        }
        slack += 0.25;
    }
    best
}

/// A key as `f` malicious committee members at `gamma` times the honest norm would force it:
/// every malicious dealing is the same sign pattern (so they add up), plus one honest dealing.
fn worst_case_key(ring: &RingCtx, setup: &Setup, gamma: f64, id: &[u8]) -> (ibe::Mpk, IdentityKey) {
    let p = &setup.params;
    let (mpk, _s_prime, s) = central_keygen(ring, b"worst-case");
    let mut rng = ShakeRng::from_parts(&[b"worst-case-masks"]);
    // f dealers add the same flat vector at slack `gamma`; the f + 1 honest dealers of the
    // committee add a Gaussian each.
    // The sign pattern (+ on the coefficients that carry the message, - elsewhere) is the one
    // that maximises the mean of the rounding term of u2 against z3 (`ibe::rounding_bias`).
    // For the other noise terms only the norm matters.
    let mut mask = |sigma: f64| -> Poly {
        let honest = GaussianSampler::new(sigma * ((setup.f + 1) as f64).sqrt())
            .sample_poly(ring.m, ring.d, &mut rng);
        let amp = (setup.f as f64 * gamma * sigma) as i64;
        let aligned = Poly(
            (0..ring.d)
                .map(|i| {
                    ring.m
                        .from_centered(if i < KEM_MSG_BITS { amp } else { -amp })
                })
                .collect(),
        );
        ring.add(&honest, &aligned)
    };
    let p0 = mask(p.sigma_p_deal);
    let p1 = mask(p.sigma_p_deal);
    let p3 = mask(p.sigma_p_prime_deal);
    let h_id = ring.expand_h_id(id);
    let w = ring.add(
        &p0,
        &ring.add(&ring.mul(&mpk.a, &p1), &ring.mul(&h_id, &p3)),
    );
    let (c0, _) = ring.decomp(&ring.sub(&mpk.t, &w));
    let z1 = ring.add(&p1, &ring.mul(&ring.ntt(&s), &c0));
    let key = IdentityKey::complete(ring, &mpk, &h_id, z1, c0, p3);
    (mpk, key)
}

/// `(max |noise|, rms noise)` over `encs` encryptions, 256 coefficients each.
fn decryption_noise(
    ring: &RingCtx,
    mpk: &ibe::Mpk,
    key: &IdentityKey,
    id: &[u8],
    encs: usize,
) -> (f64, f64) {
    let q = ring.params.q;
    let half_q = (q >> 1) as i64;
    let threads = default_threads();
    let mut chunks: Vec<(usize, f64, f64)> = (0..threads).map(|t| (t, 0.0, 0.0)).collect();
    let per = encs.div_ceil(threads);
    par_map_mut(&mut chunks, threads, |_, slot| {
        let mut rng = ShakeRng::from_parts(&[b"noise", &(slot.0 as u64).to_le_bytes()]);
        let (mut max, mut sum_sq) = (0.0f64, 0.0f64);
        for _ in 0..per {
            let seed = rng.next_bytes32();
            let ct = ibe::encrypt_with_seed(ring, mpk, id, b"", b"", seed);
            let raw = ibe::kem_decaps_raw(ring, key, &ct.kem_bytes).unwrap();
            for (i, &c) in raw.iter().enumerate() {
                let bit = ((seed[i >> 3] >> (i & 7)) & 1) as i64;
                // Remove Encode(seed); what is left is the noise, centred mod q.
                let mut e = c - bit * half_q;
                if e > half_q {
                    e -= q as i64;
                } else if e < -half_q {
                    e += q as i64;
                }
                let e = e as f64;
                max = max.max(e.abs());
                sum_sq += e * e;
            }
        }
        slot.1 = max;
        slot.2 = sum_sq;
    });
    let max = chunks.iter().map(|c| c.1).fold(0.0, f64::max);
    let sum_sq: f64 = chunks.iter().map(|c| c.2).sum();
    (max, (sum_sq / (per * threads * KEM_MSG_BITS) as f64).sqrt())
}

/// Noise of one profile with `f` malicious committee members at slack `gamma`. Returns the margin
/// in bits of the split bound (Gaussian-like part at the 2^-128 tail plus the bounded rounding of v).
fn noise_margin(params: C1Params, n: usize, f: usize, gamma: f64, encs: usize) -> f64 {
    let setup = Setup::new(params, n, f);
    let ring = RingCtx::new(params);
    let id = b"noise-identity";
    let quarter = (params.q / 4) as f64;
    let tail = (2.0 * (2.0f64.powi(128) * params.d as f64).ln()).sqrt(); // 13.93, as params.md
    let (mpk, key) = worst_case_key(&ring, &setup, gamma, id);
    ibe::key_valid(&ring, &mpk, &setup.key_bounds(), id, &key).expect("worst-case key is KeyValid");
    let ct = ibe::encrypt_with_seed(&ring, &mpk, id, b"worst case", b"", [5; 32]);
    assert_eq!(
        ibe::decrypt(&ring, &mpk, &setup.key_bounds(), id, &key, &ct, b"").unwrap(),
        b"worst case"
    );
    let (max, rms) = decryption_noise(&ring, &mpk, &key, id, encs);
    // The rounding of v contributes a bounded term (|delta_v| <= 2^(nu_v - 1), variance
    // 2^(2 nu_v) / 12); the rest is a sum of many products and is treated as Gaussian.
    let dv_var = 2.0f64.powi(2 * params.nu_v as i32) / 12.0;
    let gauss_rms = (rms * rms - dv_var).max(0.0).sqrt();
    let split_bound = tail * gauss_rms + 2.0f64.powi(params.nu_v as i32 - 1);
    let margin = quarter.log2() - split_bound.log2();
    eprintln!(
        "{} f = {f} gamma = {gamma:.2}: {encs} encryptions: max |noise| = 2^{:.2}, rms = 2^{:.2}; bound {tail:.2} x 2^{:.2} + 2^{} = 2^{:.2}; q/4 = 2^{:.2}; margin {margin:+.2} bits; {tail:.2} x rms = 2^{:.2}; key norm 2^{:.2} (B_z 2^{:.2})",
        params.name,
        max.log2(),
        rms.log2(),
        gauss_rms.log2(),
        params.nu_v - 1,
        split_bound.log2(),
        quarter.log2(),
        (tail * rms).log2(),
        ring.norm_sq(&[&key.z_full0, &key.z1, &key.c0, &key.z3])
            .sqrt()
            .log2(),
        setup.b_z().log2()
    );
    assert!(max < quarter, "a decryption failure was observed");
    margin
}

/// tests.md R-13, at the slack the V3S check proves. `C1_NOISE_ENC_LOG2` sets the number of
/// encryptions per case (default 2^11; the report records a 2^16 run).
#[test]
fn c1v2_decryption_noise_worst_case_dealers() {
    let params = C1Params::P_R4096;
    let setup = Setup::new(params, 100, 33);
    let encs = 1usize << env_log2("C1_NOISE_ENC_LOG2", 11);
    let block = V3sSpec {
        degree: 1,
        ..crate::dealing::DealingSpec::prep(&setup, 0).blocks[0]
    };

    // The slack the check proves, at 2^-128 and at 2^-192 per challenge.
    let slack_128 = v3s::proven_slack(block.rows, block.dim, 128);
    let slack_192 = v3s::proven_slack(block.rows, block.dim, 192);
    eprintln!(
        "proven slack of the mask dealing: {slack_128:.2} at 2^-128 per challenge, {slack_192:.2} at 2^-192"
    );
    assert!((slack_128 - 9.13).abs() < 0.05 && (slack_192 - 11.05).abs() < 0.05);
    let slack_p3 = v3s::proven_slack(384, 4096, 192);
    assert!((slack_p3 - 12.45).abs() < 0.05);
    assert!(
        slack_192.max(slack_p3) <= params.gamma_dec,
        "the noise budget covers the proven slack"
    );
    assert!(
        slack_192.max(slack_p3) <= params.gamma_key,
        "the KeyValid bound covers it too"
    );
    assert!(
        params.modulus_covers_dealings(),
        "q is inside the range of the detection lemma"
    );

    // What the check really lets through for the mask dealing, without retrying.
    // (The acceptance test does not depend on the sharing degree; use a 4-party sharing.)
    let measured = largest_accepted_slack(&block, params.q, 6);
    eprintln!(
        "largest flat secret accepted by V3S with zero blinding: {measured:.2} x honest norm"
    );
    assert!(measured >= 3.0 && measured < slack_128);

    // The profile in use: positive margin at every slack up to the proven one.
    for gamma in [measured, 8.0, slack_128, params.gamma_dec] {
        let margin = noise_margin(params, 100, 33, gamma, encs);
        assert!(margin > 1.0, "less than one bit of margin at slack {gamma}");
    }
    // params.md's profile (release budget 2^40) for comparison: about a bit at the slack it
    // budgets, almost nothing at the proven one.
    let spec = C1Params::P_R4096_SPEC_Q40;
    assert!(noise_margin(spec, 100, 33, 8.0, encs) > 0.8);
    let at_proven = noise_margin(spec, 100, 33, slack_192, encs);
    assert!(
        at_proven < 1.0,
        "params.md's profile has margin {at_proven} at the proven slack"
    );

    // The n = 2000 profile, 666 malicious committee members (IMPLEMENTATION_NOTES §5 predicts
    // 1.53, 1.25 and 1.05 bits).
    let n2000 = C1Params::P_R4096_N2000;
    assert!(slack_192.max(slack_p3) <= n2000.gamma_dec.min(n2000.gamma_key));
    assert!(n2000.modulus_covers_dealings());
    for gamma in [8.0, slack_128, n2000.gamma_dec] {
        let margin = noise_margin(n2000, 2000, 666, gamma, encs);
        assert!(
            margin > 0.9,
            "P-R4096-N2000: {margin} bits at slack {gamma}"
        );
    }
}

/// The conditions (C1) to (C4) of theorem.md hold at the constants of the two profiles, with
/// the tail allowance of the hint bound included in (C4).
#[test]
fn c1v2_theorem_conditions_hold_at_the_profiles() {
    use crate::params::{NTRU_GS_BOUND, eta_zn};
    for (params, n, f) in C1Params::PROFILES {
        // Each profile covers the shape it was derived for.
        assert!(Setup::try_new(params, n, f).is_ok(), "{}", params.name);
        assert!(
            params.min_honest_dkg_dealers <= n - 2 * f,
            "{}",
            params.name
        );
        assert_eq!(params.max_f, f, "{}", params.name);
        let d = params.d;
        let s = C1Params::post_proof_width(params.sigma_s_deal);
        let p = C1Params::post_proof_width(params.sigma_p_deal);
        let pp = C1Params::post_proof_width(params.sigma_p_prime_deal);
        // (C1) the part of a dealt secret that the proof leaves hidden is a Gaussian.
        assert!(s.min(p) >= 2f64.sqrt() * eta_zn(2 * d) && pp >= 2f64.sqrt() * eta_zn(d));
        // (C2) identity smoothing under the trapdoor quality the reduction accepts.
        let c2 = NTRU_GS_BOUND * (params.q as f64).sqrt() * eta_zn(2 * d);
        assert!(
            pp >= c2,
            "{}: sigma'_p' = 2^{:.3} < 2^{:.3}",
            params.name,
            pp.log2(),
            c2.log2()
        );
        // (C3) the two halves of a mask.
        let tilde = (p * p - pp * pp).sqrt();
        assert!(tilde * pp / p >= eta_zn(d));
        // (C4) Hint-RLWE.
        let sigma0 = params.hint_rlwe_sigma0();
        let need = 2f64.sqrt() * eta_zn(d);
        eprintln!(
            "{}: sigma'_s {s:.3}, sigma'_p 2^{:.4}, sigma'_p' 2^{:.4}, sigma~_p 2^{:.4}, B_hint 2^{:.4}, sigma_0 {sigma0:.6} (needs {need:.6}); (C2) allows a trapdoor up to {:.4} sqrt(q)",
            params.name,
            p.log2(),
            pp.log2(),
            tilde.log2(),
            params.b_hint().log2(),
            pp / (params.q as f64).sqrt() / eta_zn(2 * d),
        );
        assert!(
            sigma0 >= need,
            "{}: sigma_0 = {sigma0} < {need}",
            params.name
        );
        // The width is the least one: half a percent less fails.
        let narrower = C1Params {
            sigma_p_deal: params.sigma_p_deal * 0.995,
            ..params
        };
        assert!(narrower.hint_rlwe_sigma0() < need);
    }
}

// ------------------------------------------------------------------ R-14

/// tests.md R-14: `max_j sum_i |c_i(zeta_j)|^2` against `Q' d (2M+1)^2 / 12`.
/// `C1_HINT_SAMPLES_LOG2` sets `Q'` (default 2^16; the report records a 2^20 run).
#[test]
fn c1v2_hint_bound_tail() {
    let params = C1Params::P_R4096;
    let d = params.d;
    let m_dec = params.m_decomp();
    assert_eq!(m_dec, 2048);
    let log_q = env_log2("C1_HINT_SAMPLES_LOG2", 16);
    let samples = 1usize << log_q;
    let threads = default_threads();
    let per = samples.div_ceil(threads);
    let mut acc: Vec<(usize, Vec<f64>)> = (0..threads).map(|t| (t, vec![0.0; d])).collect();
    par_map_mut(&mut acc, threads, |_, slot| {
        let mut rng = ShakeRng::from_parts(&[b"hint", &(slot.0 as u64).to_le_bytes()]);
        let mut buf = vec![0u8; 2 * d];
        let mut c = vec![0.0f64; d];
        for _ in 0..per {
            rng.fill_bytes(&mut buf);
            for (k, x) in c.iter_mut().enumerate() {
                // Decomp_0 of a uniform element: uniform on -M..M with half weight at the ends.
                let r = (u16::from_le_bytes([buf[2 * k], buf[2 * k + 1]]) & 0x1fff) as i64;
                *x = ((r + 1) / 2 - m_dec as i64) as f64;
            }
            for (s, z) in slot.1.iter_mut().zip(embed(&c)) {
                *s += z.0 * z.0 + z.1 * z.1;
            }
        }
    });
    let q_eff = (per * threads) as f64;
    let max = (0..d)
        .map(|j| acc.iter().map(|a| a.1[j]).sum::<f64>())
        .fold(0.0, f64::max);
    let b_hint = q_eff * d as f64 * ((2 * m_dec + 1) as f64).powi(2) / 12.0;
    let ratio = max / b_hint;
    // Each |c(zeta_j)|^2 is close to exponential with mean d V; the sum of Q' of them exceeds
    // Q' d V (1 + delta) with probability about exp(-Q' delta^2 / 2). At 2^-128 over d roots:
    let delta = (2.0 * (2.0f64.powi(128) * d as f64).ln() / q_eff).sqrt();
    eprintln!(
        "Q' = 2^{log_q}: max_j sum |c_i(zeta_j)|^2 / (Q' d (2M+1)^2 / 12) = {ratio:.5}; tail allowance 1 + {delta:.5}"
    );
    assert!(ratio < 1.0 + delta, "hint bound exceeded");
    assert!(ratio > 0.99, "the bound is not loose by more than 1%");
    // At the release budgets in use the same allowance is 1 + 5.3e-5 (Q = 2^36) and
    // 1 + 4.3e-4 (Q = 2^30): below 0.03 % of the mask width.
    for p in [C1Params::P_R4096, C1Params::P_R4096_N2000] {
        let delta_q =
            (2.0 * (2.0f64.powi(128) * d as f64).ln() / 2.0f64.powi(p.log2_releases as i32)).sqrt();
        assert!(delta_q < 5e-4);
    }
}

// ------------------------------------------------------------------ R-12

type Z = BigInt;

/// Negacyclic product of integer polynomials of the same power-of-two length.
fn zmul(a: &[Z], b: &[Z]) -> Vec<Z> {
    let m = a.len();
    let bits = |v: &[Z]| v.iter().map(|x| x.bits()).max().unwrap_or(0);
    if bits(a) + bits(b) + 16 < 126 {
        let ai: Vec<i128> = a.iter().map(|x| x.to_i128().unwrap()).collect();
        let bi: Vec<i128> = b.iter().map(|x| x.to_i128().unwrap()).collect();
        let mut out = vec![0i128; m];
        for (i, &x) in ai.iter().enumerate() {
            if x == 0 {
                continue;
            }
            for (j, &y) in bi.iter().enumerate() {
                let k = i + j;
                if k < m {
                    out[k] += x * y;
                } else {
                    out[k - m] -= x * y;
                }
            }
        }
        return out.into_iter().map(Z::from).collect();
    }
    let mut out = vec![Z::zero(); m];
    for (i, x) in a.iter().enumerate() {
        if x.is_zero() {
            continue;
        }
        for (j, y) in b.iter().enumerate() {
            let k = i + j;
            if k < m {
                out[k] += x * y;
            } else {
                out[k - m] -= x * y;
            }
        }
    }
    out
}

fn split(f: &[Z]) -> (Vec<Z>, Vec<Z>) {
    (
        f.iter().step_by(2).cloned().collect(),
        f.iter().skip(1).step_by(2).cloned().collect(),
    )
}

/// Field norm to the subring of half the degree: `N(f)(x^2) = f(x) f(-x)`.
fn field_norm(f: &[Z]) -> Vec<Z> {
    let (fe, fo) = split(f);
    let h = fe.len();
    let e2 = zmul(&fe, &fe);
    let o2 = zmul(&fo, &fo);
    // fe^2 - y fo^2 with y^h = -1.
    (0..h)
        .map(|k| {
            if k == 0 {
                &e2[0] + &o2[h - 1]
            } else {
                &e2[k] - &o2[k - 1]
            }
        })
        .collect()
}

/// `F'(x^2) g(-x)` for `F'` of half the length.
fn lift(fp: &[Z], g: &[Z]) -> Vec<Z> {
    let (ge, go) = split(g);
    let even = zmul(fp, &ge);
    let odd = zmul(fp, &go);
    let mut out = Vec::with_capacity(g.len());
    for k in 0..fp.len() {
        out.push(even[k].clone());
        out.push(-&odd[k]);
    }
    out
}

fn max_bits(a: &[Z], b: &[Z]) -> u64 {
    a.iter().chain(b).map(|x| x.bits()).max().unwrap_or(0)
}

fn to_scaled(a: &[Z], shift: u64) -> Vec<f64> {
    a.iter().map(|x| (x >> shift).to_f64().unwrap()).collect()
}

/// Babai reduction of `(F, G)` against `(f, g)` (Pornin-Prest, Algorithm 7).
fn reduce(f: &[Z], g: &[Z], big_f: &mut Vec<Z>, big_g: &mut Vec<Z>) {
    let size = max_bits(f, g).max(53);
    let sh_fg = size - 53;
    let fe = embed(&to_scaled(f, sh_fg));
    let ge = embed(&to_scaled(g, sh_fg));
    let denom: Vec<f64> = fe
        .iter()
        .zip(&ge)
        .map(|(a, b)| a.0 * a.0 + a.1 * a.1 + b.0 * b.0 + b.1 * b.1)
        .collect();
    let mut stalls = 0;
    loop {
        let size_big = max_bits(big_f, big_g).max(53);
        if size_big < size {
            break;
        }
        let sh_big = size_big - 53;
        let bf = embed(&to_scaled(big_f, sh_big));
        let bg = embed(&to_scaled(big_g, sh_big));
        let k_hat: Vec<C> = (0..f.len())
            .map(|j| {
                let num = {
                    let a = cmul(bf[j], (fe[j].0, -fe[j].1));
                    let b = cmul(bg[j], (ge[j].0, -ge[j].1));
                    (a.0 + b.0, a.1 + b.1)
                };
                (num.0 / denom[j], num.1 / denom[j])
            })
            .collect();
        // k 2^e ~ F / f. Take up to 25 bits of the floating-point quotient per round.
        let gap = sh_big - sh_fg;
        let extra = gap.min(25);
        let e = gap - extra;
        let scale = 2.0f64.powi(extra as i32);
        let k: Vec<Z> = unembed(k_hat)
            .into_iter()
            .map(|x| Z::from((x * scale).round() as i64))
            .collect();
        if k.iter().all(|x| x.is_zero()) {
            break;
        }
        let kf = zmul(&k, f);
        let kg = zmul(&k, g);
        for i in 0..f.len() {
            big_f[i] -= &kf[i] << e;
            big_g[i] -= &kg[i] << e;
        }
        // Stop if a round made no progress (the quotient is below the float precision).
        if max_bits(big_f, big_g).max(53) >= size_big && e == 0 {
            stalls += 1;
            if stalls > 2 {
                break;
            }
        }
    }
}

/// `(F, G)` with `f G - g F = q` over `Z[x]/(x^m + 1)`, or `None` if the resultants share a factor.
fn ntru_solve(f: &[Z], g: &[Z], q: &Z) -> Option<(Vec<Z>, Vec<Z>)> {
    if f.len() == 1 {
        let e = f[0].extended_gcd(&g[0]);
        if !e.gcd.is_one() {
            return None;
        }
        // u f + v g = 1  =>  f (u q) - g (-v q) = q.
        return Some((vec![-(&e.y * q)], vec![&e.x * q]));
    }
    let (fp, gp) = ntru_solve(&field_norm(f), &field_norm(g), q)?;
    let mut big_f = lift(&fp, g);
    let mut big_g = lift(&gp, f);
    reduce(f, g, &mut big_f, &mut big_g);
    Some((big_f, big_g))
}

fn norm2(a: &[Z], b: &[Z]) -> f64 {
    a.iter()
        .chain(b)
        .map(|x| x.to_f64().unwrap().powi(2))
        .sum::<f64>()
        .sqrt()
}

/// Gram-Schmidt norm of the NTRU basis `[[g, -f], [G, -F]]`:
/// `max(||(g, f)||, ||(q f* / (f f* + g g*), q g* / (f f* + g g*))||)`. It depends on `(f, g)` only.
fn gs_norm(f: &[Z], g: &[Z], q: f64) -> (f64, f64) {
    let m = f.len();
    let fe = embed(&to_scaled(f, 0));
    let ge = embed(&to_scaled(g, 0));
    let second: f64 = (0..m)
        .map(|j| {
            let den = fe[j].0 * fe[j].0 + fe[j].1 * fe[j].1 + ge[j].0 * ge[j].0 + ge[j].1 * ge[j].1;
            q * q / den
        })
        .sum::<f64>()
        / m as f64;
    (norm2(f, g), second.sqrt())
}

/// The trapdoor generator of the reduction (theorem.md, Hyb3): sample Falcon-type `(f, g)` of
/// total norm about `1.17 sqrt(q)`, keep it if the Gram-Schmidt norm of the basis is at most
/// `NTRU_GS_BOUND sqrt(q)` (the constant of condition (C2)), complete it to `(F, G)`, and check
/// the equation. Returns `(||(f,g)||, GS norm, ||(F,G)||, attempts)`.
fn ntru_trapdoor(params: C1Params, d: usize) -> (f64, f64, f64, usize) {
    let q = params.q;
    let qf = q as f64;
    let accept = crate::params::NTRU_GS_BOUND * qf.sqrt();
    let sampler = GaussianSampler::new(1.17 * (qf / (2.0 * d as f64)).sqrt());
    let ring = RingCtx::new(C1Params { d, ..params });
    let mut rng = ShakeRng::from_parts(&[b"ntru", &(d as u64).to_le_bytes()]);
    let mut attempts = 0;
    loop {
        attempts += 1;
        let fi: Vec<i64> = (0..d).map(|_| sampler.sample_i64(&mut rng)).collect();
        let gi: Vec<i64> = (0..d).map(|_| sampler.sample_i64(&mut rng)).collect();
        let f: Vec<Z> = fi.iter().map(|&x| Z::from(x)).collect();
        let g: Vec<Z> = gi.iter().map(|&x| Z::from(x)).collect();
        let (first, second) = gs_norm(&f, &g, qf);
        let gs = first.max(second);
        if gs > accept {
            continue;
        }
        // h = g / f mod q exists: f is a unit of R_q.
        let f_ntt = ring.ntt(&Poly(fi.iter().map(|&x| ring.m.from_centered(x)).collect()));
        if f_ntt.0.iter().any(|&x| x == 0) {
            continue;
        }
        let Some((big_f, big_g)) = ntru_solve(&f, &g, &Z::from(q)) else {
            continue;
        };
        // f G - g F = q exactly.
        let fg = zmul(&f, &big_g);
        let gf = zmul(&g, &big_f);
        for k in 0..d {
            let want = if k == 0 { Z::from(q) } else { Z::zero() };
            assert_eq!(&fg[k] - &gf[k], want, "NTRU equation at coefficient {k}");
        }
        // h f = g mod q.
        let inv = ring.m.batch_inv(&f_ntt.0).unwrap();
        let g_ntt = ring.ntt(&Poly(gi.iter().map(|&x| ring.m.from_centered(x)).collect()));
        let h = crate::ring::NttPoly(
            g_ntt
                .0
                .iter()
                .zip(&inv)
                .map(|(&a, &b)| ring.m.mul(a, b))
                .collect(),
        );
        assert_eq!(ring.ntt_mul(&h, &f_ntt), g_ntt);
        assert!(
            big_f.iter().chain(&big_g).all(|x| x.abs().bits() < 62),
            "(F, G) is reduced"
        );
        return (first, gs, norm2(&big_f, &big_g), attempts);
    }
}

/// The reduction object at a small degree, so the solver stays exercised.
#[test]
fn c1v2_ntru_trapdoor_small_degree() {
    let params = C1Params::P_R4096;
    let accept = crate::params::NTRU_GS_BOUND * (params.q as f64).sqrt();
    for d in [256usize, 512] {
        let (fg, gs, big, attempts) = ntru_trapdoor(params, d);
        eprintln!(
            "d = {d}: ||(f,g)|| = {:.3} sqrt(q), GS = {:.3} sqrt(q), ||(F,G)|| = {:.3} sqrt(q), {attempts} attempt(s)",
            fg / (params.q as f64).sqrt(),
            gs / (params.q as f64).sqrt(),
            big / (params.q as f64).sqrt()
        );
        assert!(gs <= accept);
    }
}

/// tests.md R-12: a Falcon-type `(f, g, F, G)` at d = 4096 for the P-R4096 modulus, with
/// `||T||_GS <= NTRU_GS_BOUND sqrt(q)`. Proof support only; the protocol never builds it.
/// Ignored by default (about a minute of big-integer arithmetic); the recorded run is in
/// docs/reports/pqtr-c1-v2.md.
#[test]
#[ignore]
fn c1v2_ntru_trapdoor_d4096_reduction_object() {
    let params = C1Params::P_R4096;
    let sqrt_q = (params.q as f64).sqrt();
    let t0 = std::time::Instant::now();
    let (fg, gs, big, attempts) = ntru_trapdoor(params, 4096);
    eprintln!(
        "d = 4096, q = {}: ||(f,g)|| = {:.4} sqrt(q), ||T||_GS = {:.4} sqrt(q), ||(F,G)|| = {:.2} sqrt(q), {attempts} attempt(s), {:?}",
        params.q,
        fg / sqrt_q,
        gs / sqrt_q,
        big / sqrt_q,
        t0.elapsed()
    );
    assert!(gs <= crate::params::NTRU_GS_BOUND * sqrt_q);
}
