//! GF(3329): `pqtr_mpc::field::F` against the model type `gf3329` (GF3329.thy).
use pqtr_conformance::{Req, Rng, Runner};
use pqtr_mpc::field::{F, Q};

const NEEDS: &[&str] = &["gf_add", "gf_sub", "gf_mul", "gf_neg", "gf_inv", "gf_pow"];

fn check(r: &mut Runner, a: u16, b: u16) {
    let one = |r: &mut Runner, cmd: &str| r.ints(Req::new(cmd).tok(a).tok(b).as_str())[0];
    assert_eq!(one(r, "gf_add"), (F(a) + F(b)).0 as i128, "add {a} {b}");
    assert_eq!(one(r, "gf_sub"), (F(a) - F(b)).0 as i128, "sub {a} {b}");
    assert_eq!(one(r, "gf_mul"), (F(a) * F(b)).0 as i128, "mul {a} {b}");
    assert_eq!(one(r, "gf_pow"), F(a).pow(b).0 as i128, "pow {a} {b}");
}

#[test]
fn field_operations_agree() {
    let Some(mut r) = Runner::start(NEEDS) else {
        return;
    };
    let edge = [0, 1, 2, 1664, 1665, Q - 2, Q - 1];
    for a in edge {
        for b in edge {
            check(&mut r, a, b);
        }
    }
    let mut rng = Rng::new(0x6f33_2901);
    for _ in 0..2000 {
        check(
            &mut r,
            rng.below(Q as u64) as u16,
            rng.below(Q as u64) as u16,
        );
    }
}

/// Every element: negation, and the inverse (0 for 0 in the model; the code is only called on
/// nonzero elements and returns 0^(q-2) = 0 for 0 as well).
#[test]
fn negation_and_inverse_agree_everywhere() {
    let Some(mut r) = Runner::start(NEEDS) else {
        return;
    };
    for a in 0..Q {
        let neg = r.ints(Req::new("gf_neg").tok(a).as_str())[0];
        assert_eq!(neg, (F(0) - F(a)).0 as i128, "neg {a}");
        let inv = r.ints(Req::new("gf_inv").tok(a).as_str())[0];
        assert_eq!(inv, F(a).inv().0 as i128, "inv {a}");
    }
}

/// Reductions of wide values agree with the residue.
#[test]
fn reductions_agree() {
    let Some(mut r) = Runner::start(NEEDS) else {
        return;
    };
    let mut rng = Rng::new(0x6f33_2902);
    for i in 0..1000 {
        let x = if i < 4 {
            [0, u32::MAX, 3329, 3328][i]
        } else {
            rng.next() as u32
        };
        // The model's residue of an integer is `gfi`; adding zero returns it.
        let want = r.ints(Req::new("gf_add").tok(x).tok(0).as_str())[0];
        assert_eq!(F::reduce_u32(x).0 as i128, want, "reduce_u32 {x}");
        let y = rng.next() >> rng.below(40);
        let want = r.ints(Req::new("gf_add").tok(y).tok(0).as_str())[0];
        assert_eq!(F::reduce_u64(y).0 as i128, want, "reduce_u64 {y}");
    }
}
