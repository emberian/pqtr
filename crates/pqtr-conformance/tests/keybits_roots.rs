//! The square-root bit at 3329: `canonical_root_inv` and the field against `sq`, `bit`, `half`
//! and `croot` of Sqrt_Bits.thy (through the interpretation at 3329) and `gf_res`, `gf_bit` of
//! MLKEM_Keygen.thy. Every residue is checked.
use pqtr_conformance::{Reply, Req, Runner};
use pqtr_mpc::conformance::canonical_root_inv;
use pqtr_mpc::field::{F, Q};

const NEEDS: &[&str] = &[
    "kb_sq",
    "kb_bit",
    "kb_half",
    "kb_croot",
    "kb_gf_res",
    "kb_gf_bit",
];

fn croot(r: &mut Runner, y: u16) -> Option<u16> {
    let reply = r.call(Req::new("kb_croot").tok(y).as_str());
    let mut reply = Reply::new(&reply);
    let c = reply.opt(|p| p.int() as u16);
    reply.end();
    c
}

fn flag(r: &mut Runner, cmd: &str, x: u32) -> bool {
    r.ints(Req::new(cmd).tok(x).as_str())[0] == 1
}

/// For every y: the code has a root exactly where the model's canonical root is defined (the
/// nonzero squares), and what it returns is the inverse of that root.
#[test]
fn canonical_root_agrees_on_every_residue() {
    let Some(mut r) = Runner::start(NEEDS) else {
        return;
    };
    let half = r.ints("kb_half")[0];
    assert_eq!(half, (Q / 2) as i128, "the canonical roots are 1..=half");
    let mut squares = 0;
    for y in 0..Q {
        let model = croot(&mut r, y);
        let code = canonical_root_inv(F(y));
        assert_eq!(model.is_some(), code.is_some(), "is {y} a nonzero square");
        if let (Some(c), Some(u)) = (model, code) {
            assert!((1..=half).contains(&(c as i128)), "root {c} of {y}");
            assert_eq!(u, F(c).inv(), "1/croot({y})");
            assert_eq!(u * F(c), F(1));
            squares += 1;
        }
    }
    // mlkem_card_squares
    assert_eq!(squares, 1664);
}

/// For every nonzero x: the square, and the bit. The code's bit of x is "x is the root the
/// collector publishes the inverse of", i.e. x u = 1 with u = `canonical_root_inv(x^2)`, and
/// x u = -1 otherwise. The model's bit is `gf_bit x` (and `bit` on the residue).
#[test]
fn bit_is_the_canonical_root_for_every_unit() {
    let Some(mut r) = Runner::start(NEEDS) else {
        return;
    };
    let mut ones = 0;
    for x in 1..Q {
        let y = F(x) * F(x);
        assert_eq!(
            r.ints(Req::new("kb_sq").tok(x).as_str())[0],
            y.0 as i128,
            "sq {x}"
        );
        let u = canonical_root_inv(y).expect("a nonzero square has a root");
        let xu = F(x) * u;
        assert!(xu == F(1) || xu == F(0) - F(1), "x / c is 1 or -1 at {x}");
        let model = flag(&mut r, "kb_gf_bit", x as u32);
        assert_eq!(
            model,
            flag(&mut r, "kb_bit", x as u32),
            "gf_bit and bit at {x}"
        );
        assert_eq!(xu == F(1), model, "bit of {x}");
        ones += model as u32;
    }
    assert_eq!(ones, 1664);
}

/// The residue of the field type is the canonical representative the code keeps in `F`.
#[test]
fn residue_agrees() {
    let Some(mut r) = Runner::start(NEEDS) else {
        return;
    };
    for x in (0..3 * Q as u32)
        .step_by(7)
        .chain([0, 3328, 3329, 6657, 6658, u32::MAX])
    {
        let model = r.ints(Req::new("kb_gf_res").tok(x).as_str())[0];
        assert_eq!(model, F::reduce_u32(x).0 as i128, "residue of {x}");
    }
}

/// Controls: the comparison does compare. The model's root of another square is not the
/// code's, and the bit of -x is not the bit of x.
#[test]
fn control_shifted_inputs_disagree() {
    let Some(mut r) = Runner::start(NEEDS) else {
        return;
    };
    let c = croot(&mut r, 9).expect("9 is a square");
    assert_ne!(canonical_root_inv(F(4)).unwrap(), F(c).inv());
    for x in [1u16, 2, 1664, 1665, 3328] {
        let y = F(x) * F(x);
        let u = canonical_root_inv(y).unwrap();
        let code = F(x) * u == F(1);
        assert_ne!(
            code,
            flag(&mut r, "kb_gf_bit", (Q - x) as u32),
            "bit of -{x}"
        );
    }
}
