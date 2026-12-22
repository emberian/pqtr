//! `z` from the shared randomness: `pqtr_mpc::release::z_from_shared` against `zint` and `z_of`
//! of Shared_Z.thy.
use pqtr_conformance::{Req, Rng, Runner};
use pqtr_mpc::field::{F, Q};
use pqtr_mpc::release::{Z_ELEMS, z_from_shared};

const NEEDS: &[&str] = &["z_int", "z_of"];

/// The model's value as 32 little-endian bytes.
fn model_z(r: &mut Runner, rs: &[F]) -> [u8; 32] {
    let reply = r.call(Req::new("z_of").list(rs.iter().map(|x| x.0)).as_str());
    let digits = reply.trim();
    // decimal to bytes
    let mut out = [0u8; 32];
    for d in digits.bytes() {
        assert!(d.is_ascii_digit(), "{reply}");
        let mut carry = (d - b'0') as u32;
        for b in out.iter_mut() {
            let v = *b as u32 * 10 + carry;
            *b = v as u8;
            carry = v >> 8;
        }
        assert_eq!(carry, 0, "z is below 2^256");
    }
    out
}

fn random(rng: &mut Rng, len: usize) -> Vec<F> {
    (0..len).map(|_| F(rng.below(Q as u64) as u16)).collect()
}

#[test]
fn z_agrees() {
    let Some(mut r) = Runner::start(NEEDS) else {
        return;
    };
    let top = F(Q - 1);
    let mut cases: Vec<Vec<F>> = vec![
        vec![],
        vec![F(0); Z_ELEMS],
        vec![top; Z_ELEMS],
        vec![F(1)],
        vec![F(0), F(1)],
        // q^21 < 2^256 < q^22: the reduction starts to matter at 22 elements
        vec![top; 21],
        vec![top; 22],
        vec![top; 23],
        vec![top; 40],
    ];
    let mut unit = vec![F(0); Z_ELEMS];
    unit[Z_ELEMS - 1] = F(1);
    cases.push(unit);
    let mut rng = Rng::new(0x7a5f_0001);
    for _ in 0..200 {
        cases.push(random(&mut rng, Z_ELEMS));
    }
    for len in 0..48 {
        cases.push(random(&mut rng, len));
    }
    for rs in &cases {
        assert_eq!(z_from_shared(rs), model_z(&mut r, rs), "r = {rs:?}");
    }
}

/// Below 2^256 nothing is reduced: z is the integer itself, which the model exports too.
#[test]
fn short_inputs_are_not_reduced() {
    let Some(mut r) = Runner::start(NEEDS) else {
        return;
    };
    let mut rng = Rng::new(0x7a5f_0002);
    for len in 0..=21 {
        let rs = random(&mut rng, len);
        let req = |cmd: &str| Req::new(cmd).list(rs.iter().map(|x| x.0));
        let (int, z) = (r.call(req("z_int").as_str()), r.call(req("z_of").as_str()));
        assert_eq!(int, z, "length {len}");
    }
}

/// Control: the order of the elements matters to both sides, so a reversed input disagrees.
#[test]
fn control_reversed_input_disagrees() {
    let Some(mut r) = Runner::start(NEEDS) else {
        return;
    };
    let mut rng = Rng::new(0x7a5f_0003);
    for _ in 0..20 {
        let rs = random(&mut rng, Z_ELEMS);
        let mut rev = rs.clone();
        rev.reverse();
        assert_ne!(rs, rev);
        assert_ne!(z_from_shared(&rs), model_z(&mut r, &rev));
    }
}
