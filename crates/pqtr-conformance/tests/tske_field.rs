//! Z_q of pqtr-tske (q = 737281): `pqtr_tske::field` against the field type the TSKE models
//! are run at (Conf_Zq.thy: residues modulo q, the inverse by Fermat's theorem).
use pqtr_conformance::{Req, Rng, Runner};
use pqtr_tske::field::{add, inv, mul, neg, pow, sub};
use pqtr_tske::params::Q;

const NEEDS: &[&str] = &["tk_add", "tk_sub", "tk_mul", "tk_neg", "tk_inv", "tk_pow"];

fn model(r: &mut Runner, cmd: &str, args: &[u64]) -> u32 {
    let req = args.iter().fold(Req::new(cmd), |q, a| q.tok(a));
    r.ints(req.as_str())[0] as u32
}

fn check(r: &mut Runner, a: u32, b: u32) {
    let (x, y) = (a as u64, b as u64);
    assert_eq!(model(r, "tk_add", &[x, y]), add(a, b), "add {a} {b}");
    assert_eq!(model(r, "tk_sub", &[x, y]), sub(a, b), "sub {a} {b}");
    assert_eq!(model(r, "tk_mul", &[x, y]), mul(a, b), "mul {a} {b}");
}

const EDGE: [u32; 8] = [0, 1, 2, Q / 2, Q / 2 + 1, Q - 2, Q - 1, 3329];

#[test]
fn field_operations_agree() {
    let Some(mut r) = Runner::start(NEEDS) else {
        return;
    };
    for a in EDGE {
        for b in EDGE {
            check(&mut r, a, b);
        }
    }
    let mut rng = Rng::new(0x7153_0001);
    for _ in 0..3000 {
        check(
            &mut r,
            rng.below(Q as u64) as u32,
            rng.below(Q as u64) as u32,
        );
    }
}

#[test]
fn negation_inverse_and_powers_agree() {
    let Some(mut r) = Runner::start(NEEDS) else {
        return;
    };
    let mut rng = Rng::new(0x7153_0002);
    let mut xs: Vec<u32> = EDGE.to_vec();
    xs.extend((0..400).map(|_| rng.below(Q as u64) as u32));
    for &a in &xs {
        assert_eq!(model(&mut r, "tk_neg", &[a as u64]), neg(a), "neg {a}");
        // 0 has inverse 0 on both sides (the model by convention, the code as 0^(q-2)).
        assert_eq!(model(&mut r, "tk_inv", &[a as u64]), inv(a), "inv {a}");
        if a != 0 {
            assert_eq!(mul(a, inv(a)), 1);
        }
    }
    let exps = [
        0u64,
        1,
        2,
        Q as u64 - 2,
        Q as u64 - 1,
        Q as u64,
        u32::MAX as u64,
        u64::MAX,
    ];
    for &a in &xs[..40] {
        for e in exps
            .into_iter()
            .chain((0..4).map(|_| rng.next() >> rng.below(64)))
        {
            assert_eq!(
                model(&mut r, "tk_pow", &[a as u64, e]),
                pow(a, e),
                "pow {a} {e}"
            );
        }
    }
}

/// Control: a different operation or a shifted operand disagrees.
#[test]
fn control_other_operations_disagree() {
    let Some(mut r) = Runner::start(NEEDS) else {
        return;
    };
    assert_ne!(model(&mut r, "tk_add", &[2, 3]), mul(2, 3));
    assert_ne!(model(&mut r, "tk_inv", &[3]), inv(2));
    assert_ne!(model(&mut r, "tk_mul", &[Q as u64 - 1, 2]), mul(Q - 1, 3));
}
