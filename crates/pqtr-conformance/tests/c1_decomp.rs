//! C1's Decomp and scalar arithmetic: `ModCtx::decomp_beta`, `RingCtx::decomp`,
//! `C1Params::m_decomp` and the `ModCtx` operations against `decomp0`, `decomp1`, `M_decomp`
//! (C1_Algebra.thy) and the field the C1 models are run at (Conf_C1.thy).
use pqtr_c1::field::ModCtx;
use pqtr_c1::params::C1Params;
use pqtr_c1::ring::{Poly, RingCtx};
use pqtr_conformance::{Req, Rng, Runner};

const NEEDS: &[&str] = &[
    "c1_decomp",
    "c1_m_decomp",
    "c1_add",
    "c1_sub",
    "c1_mul",
    "c1_inv",
    "c1_syn",
    "c1_pk_b",
    "c1_fid",
];

/// The centred representative of a residue, as the specification defines it.
fn centred(q: u64, c: u64) -> i64 {
    if c > (q - 1) / 2 {
        c as i64 - q as i64
    } else {
        c as i64
    }
}

fn residue(q: u64, v: i128) -> u64 {
    v.rem_euclid(q as i128) as u64
}

fn model_decomp(r: &mut Runner, beta: u64, c: i64) -> (i64, i64) {
    let out = r.ints(Req::new("c1_decomp").tok(beta).tok(c).as_str());
    (out[0] as i64, out[1] as i64)
}

/// Residues around every kind of boundary: zero, the ends of the centred range, and the
/// ties at odd multiples of beta / 2 on both sides.
fn boundary(q: u64, beta_bits: u32) -> Vec<u64> {
    let beta = 1i128 << beta_bits;
    let half = (q as i128 - 1) / 2;
    let mut v = vec![];
    for base in [
        0,
        half,
        -half,
        beta / 2,
        -beta / 2,
        beta,
        -beta,
        3 * beta / 2,
        -3 * beta / 2,
        5 * beta / 2,
        half - half % beta,
    ] {
        for d in -2..=2 {
            let x = base + d;
            if -half <= x && x <= half {
                v.push(residue(q, x));
            }
        }
    }
    v
}

#[test]
fn decomp_agrees() {
    let Some(mut r) = Runner::start(NEEDS) else {
        return;
    };
    let mut rng = Rng::new(0xc1de_0001);
    for p in [C1Params::P_R4096, C1Params::P_R4096_N2000] {
        let m = ModCtx::new(p.q);
        // The profile's own beta, and others: the code takes any power of two from 2.
        for bits in [p.beta_bits, 1, 2, 13, 60] {
            let mut cases = boundary(p.q, bits);
            cases.extend((0..300).map(|_| rng.below(p.q)));
            for c in cases {
                let code = m.decomp_beta(c, bits);
                let centre = centred(p.q, c);
                assert_eq!(m.to_centered(c), centre, "centred representative of {c}");
                assert_eq!(
                    model_decomp(&mut r, 1 << bits, centre),
                    code,
                    "q = {}, beta = 2^{bits}, c = {centre}",
                    p.q
                );
            }
        }
    }
}

/// Ties round away from zero on both sides, at the profile's beta.
#[test]
fn ties_round_away_from_zero() {
    let Some(mut r) = Runner::start(NEEDS) else {
        return;
    };
    let p = C1Params::P_R4096;
    let m = ModCtx::new(p.q);
    let half_beta = 1i64 << (p.beta_bits - 1);
    for k in [1i64, 3, 5, 4095] {
        for sign in [1i64, -1] {
            let c = sign * k * half_beta;
            let code = m.decomp_beta(residue(p.q, c as i128), p.beta_bits);
            assert_eq!(code.0, sign * (k + 1) / 2, "c = {c}");
            assert_eq!(model_decomp(&mut r, p.beta(), c), code);
        }
    }
}

#[test]
fn bound_on_the_high_part_agrees() {
    let Some(mut r) = Runner::start(NEEDS) else {
        return;
    };
    for p in [
        C1Params::P_R4096,
        C1Params::P_R4096_SPEC_Q40,
        C1Params::P_R4096_N2000,
        C1Params::TOY_D256,
    ] {
        let model = r.ints(Req::new("c1_m_decomp").tok(p.q).tok(p.beta()).as_str())[0];
        assert_eq!(model, p.m_decomp() as i128, "{}", p.name);
        // The bound is met at the end of the centred range.
        let m = ModCtx::new(p.q);
        let top = m.decomp_beta((p.q - 1) / 2, p.beta_bits).0;
        assert!(top.unsigned_abs() <= p.m_decomp());
    }
}

/// `RingCtx::decomp`, coefficient by coefficient.
#[test]
fn ring_decomp_agrees() {
    let Some(mut r) = Runner::start(NEEDS) else {
        return;
    };
    let p = C1Params::TOY_D256;
    let ring = RingCtx::new(p);
    let mut rng = Rng::new(0xc1de_0002);
    let mut coeffs = boundary(p.q, p.beta_bits);
    coeffs.resize_with(p.d, || rng.below(p.q));
    let (c0, c1) = ring.decomp(&Poly(coeffs.clone()));
    for i in 0..p.d {
        let (hi, lo) = model_decomp(&mut r, p.beta(), centred(p.q, coeffs[i]));
        assert_eq!(c0.0[i], residue(p.q, hi as i128), "c0 at {i}");
        assert_eq!(c1.0[i], residue(p.q, lo as i128), "c1 at {i}");
    }
}

/// The scalar operations of `ModCtx`, and through them the three ring expressions of the
/// model at one coordinate. (The expressions as the validator computes them on ring elements
/// are not reached by this test.)
#[test]
fn scalar_arithmetic_agrees() {
    let Some(mut r) = Runner::start(NEEDS) else {
        return;
    };
    let p = C1Params::P_R4096;
    let m = ModCtx::new(p.q);
    let mut rng = Rng::new(0xc1de_0003);
    let call = |r: &mut Runner, cmd: &str, args: &[u64]| -> u64 {
        r.ints(args.iter().fold(Req::new(cmd), |q, a| q.tok(a)).as_str())[0] as u64
    };
    let edge = [0, 1, 2, (p.q - 1) / 2, p.q.div_ceil(2), p.q - 2, p.q - 1];
    for i in 0..600 {
        let pick = |rng: &mut Rng| {
            if i < 49 {
                edge[rng.below(7) as usize]
            } else {
                rng.below(p.q)
            }
        };
        let v: Vec<u64> = (0..7).map(|_| pick(&mut rng)).collect();
        let (a, b) = if i < 49 {
            (edge[i / 7], edge[i % 7])
        } else {
            (v[0], v[1])
        };
        assert_eq!(call(&mut r, "c1_add", &[a, b]), m.add(a, b), "add {a} {b}");
        assert_eq!(call(&mut r, "c1_sub", &[a, b]), m.sub(a, b), "sub {a} {b}");
        assert_eq!(call(&mut r, "c1_mul", &[a, b]), m.mul(a, b), "mul {a} {b}");
        if i % 20 == 0 {
            let inv = m.inv(a);
            assert_eq!(inv.is_some(), a != 0);
            assert_eq!(call(&mut r, "c1_inv", &[a]), inv.unwrap_or(0), "inv {a}");
        }
        let [a, h, p0, p1, p3, s, s1] = [v[0], v[1], v[2], v[3], v[4], v[5], v[6]];
        let syn = m.add(p0, m.add(m.mul(a, p1), m.mul(h, p3)));
        assert_eq!(call(&mut r, "c1_syn", &[a, h, p0, p1, p3]), syn);
        let beta = p.beta();
        let pk_b = m.sub(beta, m.add(m.mul(a, s), s1));
        assert_eq!(call(&mut r, "c1_pk_b", &[beta, a, s, s1]), pk_b);
        let fid = m.add(m.add(p0, m.mul(a, p1)), m.add(m.mul(pk_b, s), m.mul(h, p3)));
        assert_eq!(call(&mut r, "c1_fid", &[a, pk_b, h, p0, p1, s, p3]), fid);
    }
}

/// Controls: another beta gives another decomposition, and a tie broken the other way is
/// not the model's.
#[test]
fn control_other_beta_disagrees() {
    let Some(mut r) = Runner::start(NEEDS) else {
        return;
    };
    let p = C1Params::P_R4096;
    let m = ModCtx::new(p.q);
    let c = 3i64 << (p.beta_bits - 1);
    let code = m.decomp_beta(c as u64, p.beta_bits);
    assert_ne!(model_decomp(&mut r, 2 * p.beta(), c), code);
    assert_ne!(
        model_decomp(&mut r, p.beta(), c).0,
        1,
        "3 beta / 2 rounds to 2, not to 1"
    );
    assert_eq!(code.0, 2);
}
