//! Shamir sharing over GF(3329): `pqtr_mpc::sharing` against `shamir_eval` and `gf_points`
//! (Shamir.thy, GF3329.thy). The model shares a vector, one polynomial per coordinate; the
//! code shares one field element, and the protocol calls it once per coordinate.
use pqtr_conformance::{Req, Rng, Runner};
use pqtr_mpc::field::{F, Q};
use pqtr_mpc::sharing::{parties, shamir_shares};

const NEEDS: &[&str] = &["shamir_eval", "gf_points"];

fn field(rng: &mut Rng) -> u16 {
    rng.below(Q as u64) as u16
}

/// The model's share at `x` of the secret vector `s` under the coefficient vectors `cs`.
fn model(r: &mut Runner, s: &[u16], cs: &[Vec<u16>], x: u16) -> Vec<i128> {
    let reply = r.call(Req::new("shamir_eval").list(s).lists(cs).tok(x).as_str());
    let mut reply = pqtr_conformance::Reply::new(&reply);
    let out = reply.ints();
    reply.end();
    out
}

/// The code's shares of coordinate `m` at `points`.
fn code(s: &[u16], cs: &[Vec<u16>], m: usize, points: &[F]) -> Vec<F> {
    let randomizer: Vec<F> = cs.iter().map(|c| F(c[m])).collect();
    shamir_shares(F(s[m]), &randomizer, points)
}

fn check(r: &mut Runner, s: &[u16], cs: &[Vec<u16>], points: &[F], what: &str) {
    let by_coord: Vec<Vec<F>> = (0..s.len()).map(|m| code(s, cs, m, points)).collect();
    for (j, x) in points.iter().enumerate() {
        let want = model(r, s, cs, x.0);
        let got: Vec<i128> = by_coord.iter().map(|c| c[j].0 as i128).collect();
        assert_eq!(got, want, "{what}: s = {s:?}, cs = {cs:?}, x = {}", x.0);
    }
}

#[test]
fn evaluation_points_agree() {
    let Some(mut r) = Runner::start(NEEDS) else {
        return;
    };
    for n in [0usize, 1, 2, 4, 7, 100, 3328] {
        let want = r.ints(Req::new("gf_points").tok(n).as_str());
        // the reply is a list: its length, then the points
        assert_eq!(want[0], n as i128);
        let got: Vec<i128> = parties(n).iter().map(|x| x.0 as i128).collect();
        assert_eq!(got, want[1..], "n = {n}");
    }
}

#[test]
fn fixed_sharings_agree() {
    let Some(mut r) = Runner::start(NEEDS) else {
        return;
    };
    let pts = parties(7);
    // degree 0: every share is the secret
    check(&mut r, &[5, 0, 3328], &[], &pts, "degree 0");
    // a zero top coefficient, a zero secret, the largest residues
    check(
        &mut r,
        &[0, 1],
        &[vec![7, 3328], vec![0, 0]],
        &pts,
        "zero top coefficient",
    );
    check(
        &mut r,
        &[3328],
        &[vec![3328], vec![3328], vec![3328]],
        &pts,
        "largest residues",
    );
    // the last point the model allows
    check(
        &mut r,
        &[17, 2000],
        &[vec![1, 2], vec![3, 4]],
        &[F(3327), F(3328)],
        "last points",
    );
}

#[test]
fn seeded_sharings_agree() {
    let Some(mut r) = Runner::start(NEEDS) else {
        return;
    };
    let mut rng = Rng::new(0x5a_0001);
    for case in 0..300 {
        let n = rng.range(1, 14) as usize;
        let d = rng.below(n as u64) as usize;
        let w = rng.range(1, 5) as usize;
        let s: Vec<u16> = (0..w).map(|_| field(&mut rng)).collect();
        let cs: Vec<Vec<u16>> = (0..d)
            .map(|_| (0..w).map(|_| field(&mut rng)).collect())
            .collect();
        check(&mut r, &s, &cs, &parties(n), &format!("case {case}"));
    }
}

/// Negative control: a sharing with one coefficient changed is a different sharing, and the
/// comparison sees it at every point (the two polynomials differ by a monomial).
#[test]
fn a_changed_coefficient_is_seen() {
    let Some(mut r) = Runner::start(NEEDS) else {
        return;
    };
    let mut rng = Rng::new(0x5a_0002);
    for _ in 0..50 {
        let n = rng.range(3, 10) as usize;
        let d = rng.range(1, n as u64) as usize;
        let s = vec![field(&mut rng)];
        let cs: Vec<Vec<u16>> = (0..d).map(|_| vec![field(&mut rng)]).collect();
        let mut other = cs.clone();
        let i = rng.below(d as u64) as usize;
        other[i][0] = (other[i][0] + 1) % Q;
        let pts = parties(n);
        let code = code(&s, &cs, 0, &pts);
        let differing = pts
            .iter()
            .zip(&code)
            .filter(|(x, y)| model(&mut r, &s, &other, x.0)[0] != y.0 as i128)
            .count();
        assert_eq!(differing, n, "n = {n}, d = {d}");
    }
}
