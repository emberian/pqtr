//! The field of pqtr-sched's sharing, GF(2)[X]/(X^16 + X^12 + X^3 + X + 1), against the
//! model type `gf16` (export theory Conf_GF65536), and one polynomial's evaluation and
//! interpolation over it against `shamir_eval` (Shamir.thy) and `interp` (Formula_Sharing.thy).
mod consa_util;
use consa_util::*;
use pqtr_conformance::{Reply, Req, Rng, Runner};
use pqtr_sched::Error;
use pqtr_sched::conformance::{MAX_X, Word, evaluate, inverse, mul, reconstruct, split};

const NEEDS: &[&str] = &["g16_mul", "g16_inv_range", "g16_shamir_eval", "g16_interp"];

fn model_mul(r: &mut Runner, a: u16, b: u16) -> u16 {
    r.ints(Req::new("g16_mul").tok(a).tok(b).as_str())[0] as u16
}

#[test]
fn multiplication_agrees() {
    let Some(mut r) = Runner::start(NEEDS) else {
        return;
    };
    let edge = [0u16, 1, 2, 3, 0x100b, 0x8000, 0x8001, 0xfffe, 0xffff];
    for a in edge {
        for b in edge {
            assert_eq!(model_mul(&mut r, a, b), mul(a, b), "mul {a} {b}");
        }
    }
    let mut rng = Rng::new(0xa16_0001);
    for _ in 0..4000 {
        let (a, b) = (rng.next() as u16, rng.next() as u16);
        assert_eq!(model_mul(&mut r, a, b), mul(a, b), "mul {a} {b}");
        // Control: multiplication by a nonzero element is injective, so a changed operand
        // must change the model's product.
        if a != 0 {
            assert_ne!(model_mul(&mut r, a, b ^ 1), mul(a, b), "control {a} {b}");
        }
    }
}

/// Every element. The model's inverse of 0 is 0; the code's chain gives 0 for 0 as well.
#[test]
fn inverse_agrees_everywhere() {
    let Some(mut r) = Runner::start(NEEDS) else {
        return;
    };
    for lo in (0..65536u32).step_by(4096) {
        let got = r.call(Req::new("g16_inv_range").tok(lo).tok(4096).as_str());
        let mut got = Reply::new(&got);
        let inv = got.ints();
        got.end();
        assert_eq!(inv.len(), 4096);
        for (i, &v) in inv.iter().enumerate() {
            let a = (lo as usize + i) as u16;
            assert_eq!(v as u16, inverse(a), "inverse {a}");
        }
    }
}

fn model_eval(r: &mut Runner, key: &Word, coeffs: &[Word], x: u16) -> Word {
    let req = Req::new("g16_shamir_eval")
        .list(limbs(key))
        .lists(coeffs.iter().map(limbs))
        .tok(x);
    let got = r.call(req.as_str());
    let mut got = Reply::new(&got);
    let w = word_of(&got.ints());
    got.end();
    w
}

/// `evaluate` at any coordinate, and `split` at 1..=n, are `shamir_eval` limb by limb.
#[test]
fn evaluation_agrees() {
    let Some(mut r) = Runner::start(NEEDS) else {
        return;
    };
    let mut rng = Rng::new(0xa16_0002);
    for case in 0..120 {
        // t - 1 coefficients; t = 1 (none) and t = n are the edges.
        let t = 1 + rng.below(9) as usize;
        let key = random_word(&mut rng);
        let coeffs: Vec<Word> = (0..t - 1).map(|_| random_word(&mut rng)).collect();
        let n = if case % 3 == 0 {
            t
        } else {
            t + rng.below(5) as usize
        };
        let shares = split(&key, &coeffs, n).unwrap();
        for (i, share) in shares.iter().enumerate() {
            assert_eq!(
                *share,
                model_eval(&mut r, &key, &coeffs, (i + 1) as u16),
                "split case {case} x {}",
                i + 1
            );
        }
        for x in [0u16, 1, 0x8000, 0xffff, rng.next() as u16] {
            assert_eq!(
                evaluate(&key, &coeffs, x),
                model_eval(&mut r, &key, &coeffs, x),
                "evaluate case {case} x {x}"
            );
        }
        // Control: a changed top coefficient changes the value at every nonzero point.
        if t > 1 {
            let mut other = coeffs.clone();
            other[t - 2][0] ^= 1;
            assert_ne!(
                shares[0],
                model_eval(&mut r, &key, &other, 1),
                "control case {case}"
            );
        }
    }
    // The code's limits, which the model does not have: a threshold above n, n above 65535.
    let key = [7u8; 32];
    assert_eq!(
        split(&key, &[[1; 32]; 3], 3).err(),
        Some(Error::InvalidAccess)
    );
    assert_eq!(
        split(&key, &[], MAX_X + 1).err(),
        Some(Error::InvalidAccess)
    );
    assert_eq!(split(&key, &[], 0).err(), Some(Error::InvalidAccess));
}

fn model_interp(r: &mut Runner, points: &[(u16, Word)]) -> Word {
    let mut req = Req::new("g16_interp").tok(16).tok(points.len());
    for (x, w) in points {
        req = req.tok(x).list(limbs(w));
    }
    let got = r.call(req.as_str());
    let mut got = Reply::new(&got);
    let w = word_of(&got.ints());
    got.end();
    w
}

/// `reconstruct(points, t)` is `interp` of its first t points, for any share words (they need
/// not lie on one polynomial) at distinct nonzero coordinates.
#[test]
fn reconstruction_agrees() {
    let Some(mut r) = Runner::start(NEEDS) else {
        return;
    };
    let mut rng = Rng::new(0xa16_0003);
    for case in 0..150 {
        let len = 1 + rng.below(10) as usize;
        let t = 1 + rng.below(len as u64) as usize;
        let mut xs: Vec<u16> = Vec::new();
        while xs.len() < len {
            let x = match rng.below(4) {
                0 => 1 + rng.below(12) as u16,
                1 => 0xffff - rng.below(4) as u16,
                _ => rng.next() as u16,
            };
            if x != 0 && !xs.contains(&x) {
                xs.push(x);
            }
        }
        let points: Vec<(u16, Word)> = xs.iter().map(|&x| (x, random_word(&mut rng))).collect();
        let got = reconstruct(&points, t).unwrap();
        assert_eq!(
            got,
            model_interp(&mut r, &points[..t]),
            "case {case}: t {t} xs {xs:?}"
        );
        // Control: one changed limb of one used share changes the model's value (the Lagrange
        // weight of a point is nonzero).
        let mut other = points[..t].to_vec();
        other[0].1[0] ^= 1;
        assert_ne!(got, model_interp(&mut r, &other), "control case {case}");
        if t < len {
            assert_eq!(
                reconstruct(&points[..t - 1], t).err(),
                Some(Error::InsufficientReleases)
            );
        }
    }
    // A sharing comes back: split, then any t shares in any order.
    for _ in 0..40 {
        let t = 1 + rng.below(8) as usize;
        let n = t + rng.below(6) as usize;
        let key = random_word(&mut rng);
        let coeffs: Vec<Word> = (0..t - 1).map(|_| random_word(&mut rng)).collect();
        let shares = split(&key, &coeffs, n).unwrap();
        let pick = rng.subset(n, t);
        let points: Vec<(u16, Word)> = pick.iter().map(|&i| ((i + 1) as u16, shares[i])).collect();
        assert_eq!(reconstruct(&points, t).unwrap(), key);
        assert_eq!(model_interp(&mut r, &points), key);
    }
}

/// Where the code refuses and the model function still has a value. The model's theorems
/// take distinct nonzero points (`formula_sharing`: `pt` injective and nonzero), so these
/// inputs are outside them; the test pins both behaviours.
#[test]
fn reconstruction_refuses_zero_and_repeated_coordinates() {
    let Some(mut r) = Runner::start(NEEDS) else {
        return;
    };
    let mut rng = Rng::new(0xa16_0004);
    let w: Vec<Word> = (0..4).map(|_| random_word(&mut rng)).collect();
    // A zero coordinate: the code refuses; the model's interpolant at 0 is that point's value.
    let zero = [(5u16, w[0]), (0, w[1]), (9, w[2])];
    assert_eq!(reconstruct(&zero, 3).err(), Some(Error::InvalidAccess));
    assert_eq!(model_interp(&mut r, &zero), w[1]);
    // A repeated coordinate, also beyond the first t points: the code refuses.
    let repeat = [(5u16, w[0]), (9, w[1]), (5, w[2])];
    assert_eq!(reconstruct(&repeat, 3).err(), Some(Error::InvalidAccess));
    assert_eq!(reconstruct(&repeat, 2).err(), Some(Error::InvalidAccess));
    // The model on the first two points, which are distinct, is the code on those two alone.
    assert_eq!(
        model_interp(&mut r, &repeat[..2]),
        reconstruct(&repeat[..2], 2).unwrap()
    );
    assert_eq!(reconstruct(&[], 0).err(), Some(Error::InvalidAccess));
}
