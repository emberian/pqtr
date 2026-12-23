//! The checks of the unpacked key generation when validators are corrupted after the check coin
//! (`docs/horizon/04-precoin-commitment.md` §1.2, §3.2; report `pqtr-mpc-improve.md` §14).
//!
//! Setting of every test here: `n = 13`, `f = 4`. Party 0 is corrupt from the start and deals
//! errors to the twelve others; after reading the check challenges the adversary corrupts three
//! of them, `S`, and posts for party 0 and for `S` whatever values make the checks pass on the
//! nine that are left, `T`. Nine is `2f + 1`.
//!
//! A check of degree `2f` on nine values tests one linear condition (value 0 at 0), whose
//! coefficients depend on `T`; a check of degree `f` on nine values tests four. The first is what
//! made the dealt blind of the square check unsound under late corruption: each late set has its
//! own passing challenge, so the passing challenges are as many as the late sets. The blind is
//! now assembled from sharings of degree `f` (`Party::square_blind`), and these tests check that
//! the four conditions leave no late set its own challenge, and that once the degree check holds
//! the square check's polynomial does not depend on who is left.
use crate::{
    Params,
    ext::Ext,
    field::F,
    protocol::{BLIND, Chain, CheckFailure, Party, Pid, Plan, Post, PostBody, PublicView, Round, check_values},
    sharing::{dot, dot_base_ext, interpolate, vandermonde_extractor},
};
use std::collections::{BTreeMap, BTreeSet};

const N: usize = 13;

fn session() -> (Params, Plan) {
    let p = Params::new(N).unwrap();
    assert_eq!(p.f(), 4);
    let plan = p.keygen_plan([7; 32], &[[3; 32]], (0..N).collect(), p.f(), BTreeSet::new());
    (p, plan)
}

/// Extracted rows per chunk of dealing, and the coefficient of dealer 0 in row `i` of a chunk.
fn extraction(plan: &Plan) -> (usize, Vec<F>) {
    let k = N - plan.committees[0].corrupt_bound;
    let vmat = vandermonde_extractor(k, N);
    (k, (0..k).map(|i| vmat[i * N]).collect())
}

/// Honest programs of every party on seeds the test knows. Party 0's deal to party `j` carries
/// `err(family, chunk, j)` on top of its share of that chunk: what a corrupt dealer can do.
fn parties<'p>(plan: &'p Plan, err: &dyn Fn(usize, usize, Pid) -> F) -> Vec<Party<'p>> {
    let mut parties: Vec<Party<'p>> = (0..N).map(|i| Party::new(plan, i, [i as u8 + 1; 32])).collect();
    let deals: Vec<Vec<(Pid, Vec<F>)>> = parties.iter().map(Party::deal).collect();
    let (k, _) = extraction(plan);
    for (j, party) in parties.iter_mut().enumerate() {
        let mut inbox: BTreeMap<Pid, Vec<F>> = deals.iter().enumerate().map(|(d, out)| (d, out.iter().find(|(to, _)| *to == j).unwrap().1.clone())).collect();
        let body = inbox.get_mut(&0).unwrap();
        let mut offset = 0;
        for (t, spec) in plan.types.iter().enumerate() {
            let chunks = spec.rows.div_ceil(k);
            for c in 0..chunks {
                body[offset + c] = body[offset + c] + err(t, c, j);
            }
            offset += chunks;
        }
        party.receive_deals(&inbox);
        assert!(!party.complaint());
        // The commit round's anchors (of zero shares: no squares are announced here), so that the
        // check posts have their fingerprints.
        party.anchor_shares(&Chain::default());
    }
    parties
}

fn late_sets() -> Vec<Vec<Pid>> {
    let honest: Vec<Pid> = (1..N).collect();
    let mut out = Vec::new();
    for a in 0..honest.len() {
        for b in a + 1..honest.len() {
            for c in b + 1..honest.len() {
                out.push(vec![honest[a], honest[b], honest[c]]);
            }
        }
    }
    assert_eq!(out.len(), 220);
    out
}

/// The chain's check round when the honest parties outside `late` post `honest[j]` and party 0
/// and `late` post, for each check, the polynomial of its degree through the first values of
/// the others (what a rushing adversary does: the check then passes exactly when the honest
/// values left lie on such a polynomial).
fn check_round(plan: &Plan, honest: &[Vec<Ext>], late: &[Pid], degrees: &[usize]) -> Chain {
    let pts: Vec<F> = (0..N).map(|p| plan.points[&p]).collect();
    let left: Vec<Pid> = (1..N).filter(|p| !late.contains(p)).collect();
    let mut chain = Chain::default();
    let mut posts: Vec<Vec<Ext>> = honest.to_vec();
    for (v, &d) in degrees.iter().enumerate() {
        let basis: Vec<F> = left[..d + 1].iter().map(|&p| pts[p]).collect();
        let ys: Vec<Ext> = left[..d + 1].iter().map(|&p| honest[p][v]).collect();
        for &p in late.iter().chain(&[0]) {
            posts[p][v] = dot_base_ext(&interpolate(&basis, &[pts[p]]), &ys);
        }
    }
    for (p, values) in posts.into_iter().enumerate() {
        chain.push(Post { round: Round::Check, from: p, body: PostBody::Check { values, complaint: false, proof: None } });
    }
    chain
}

/// The public view of a check round with challenges drawn from `tag`: the squares announced are
/// `x_m(0)^2`, computed from the shares of the members of `basis` (who hold true shares), except
/// that the square of candidate `wrong` is announced one too high.
fn view(plan: &Plan, parties: &[Party<'_>], basis: &[Pid], wrong: Option<usize>, tag: u8) -> PublicView {
    let main = plan.square_blind_rows().unwrap().start - BLIND - crate::release::Z_ELEMS;
    let xs: Vec<F> = basis.iter().map(|p| plan.points[p]).collect();
    let at0 = interpolate(&xs, &[F(0)]);
    let mut y: Vec<F> = (0..main)
        .map(|m| {
            let s = dot(&at0, &basis.iter().map(|&p| parties[p].payload_rows(0)[m]).collect::<Vec<_>>());
            s * s
        })
        .collect();
    if let Some(m) = wrong {
        y[m] = y[m] + F(1);
    }
    PublicView {
        y,
        gammas: plan.types.iter().enumerate().map(|(t, spec)| Ext::sample_shake(b"late-test", &[&[tag, t as u8]], spec.rows - BLIND)).collect(),
        gamma_sq: Ext::sample_shake(b"late-test-sq", &[&[tag]], main),
        ..PublicView::default()
    }
}

fn posts(parties: &[Party<'_>], view: &PublicView) -> Vec<Vec<Ext>> {
    parties.iter().map(|party| match party.check(view) {
        PostBody::Check { values, complaint: false, .. } => values,
        _ => panic!("an honest party complained"),
    }).collect()
}

fn random_errors(seed: u64) -> Vec<F> {
    let mut rng = crate::tests::Rng(seed | 1);
    (0..N).map(|j| if j == 0 { F(0) } else { rng.nonzero() }).collect()
}

/// The challenge that defeats a check of degree `2f` on each late set is refused by the degree
/// check, on every late set.
///
/// Party 0 puts random errors `δ1`, `δ2` on two chunks of the rows of the square check's blind
/// (every honest member is hit). The degree check's challenges are set on a line through two
/// weights, so that the error it sees at member `j` is `V (g δ1_j - δ2_j)`. On a set `T` of nine
/// a condition "zero at 0" holds for one `g` (`λ_T(δ2) / λ_T(δ1)`, `λ_T` the interpolation at 0
/// on `T`): that is how a dealt blind of degree `2f` was beaten, one challenge per late set. The
/// degree check refuses every one of those 220 challenges on its own late set, through
/// `check_values`. Over all `g` of the base field and all 220 sets, no `g` makes `g δ1 - δ2` of
/// degree `f` on any `T` (four conditions on one unknown), which is the exhaustive statement for
/// this line.
#[test]
fn the_challenge_that_beats_a_degree_2f_check_on_a_late_set_is_refused_by_the_degree_check() {
    let (p, plan) = session();
    let f = p.f();
    let (k, coef) = extraction(&plan);
    let sq = plan.square_blind_rows().unwrap();
    let (c1, c2) = (sq.start.div_ceil(k), sq.start.div_ceil(k) + 1);
    assert!((c2 + 1) * k <= sq.end, "both chunks hold rows of the blind only");
    let (d1, d2) = (random_errors(11), random_errors(12));
    let parties = parties(&plan, &|t, c, j| match (t, c) {
        (0, c) if c == c1 => d1[j],
        (0, c) if c == c2 => d2[j],
        _ => F(0),
    });
    let pts: Vec<F> = (0..N).map(|q| plan.points[&q]).collect();
    // Two rows, one in each chunk, carry the line; every other row of the two chunks has weight 0.
    let (r1, r2) = (c1 * k, c2 * k);
    let v = Ext::sample_shake(b"late-test-v", &[], 1)[0];
    let base = view(&plan, &parties, &[1, 2, 3, 4, 5], None, 1);
    let at = |g: F| -> PublicView {
        let mut w = base.clone();
        for r in c1 * k..(c2 + 1) * k {
            w.gammas[0][r - BLIND] = Ext::ZERO;
        }
        w.gammas[0][r1 - BLIND] = v.scale(g * coef[0].inv());
        w.gammas[0][r2 - BLIND] = v.scale(F(0) - coef[0].inv());
        w
    };
    let (p0, p1) = (posts(&parties, &at(F(0))), posts(&parties, &at(F(1))));
    let honest_at = |g: F| -> Vec<Vec<Ext>> { p0.iter().zip(&p1).map(|(a, b)| a.iter().zip(b).map(|(&x, &y)| x + (y - x).scale(g)).collect()).collect() };
    let lambda = |t: &[Pid], e: &[F]| -> F {
        let xs: Vec<F> = t.iter().map(|&q| pts[q]).collect();
        dot(&interpolate(&xs, &[F(0)]), &t.iter().map(|&q| e[q]).collect::<Vec<_>>())
    };
    let degrees = [f, 2 * f];
    for late in late_sets() {
        let t: Vec<Pid> = (1..N).filter(|q| !late.contains(q)).collect();
        let g = lambda(&t, &d2) * lambda(&t, &d1).inv();
        let chain = check_round(&plan, &honest_at(g), &late, &degrees);
        assert_eq!(check_values(&plan, &chain), Err(CheckFailure::Degree { family: 0, target: 0 }), "late set {late:?}");
    }
    // Exhaustive over the line: g δ1 - δ2 is of degree f on no T for any g.
    let mut on_degree = 0;
    for late in late_sets() {
        let t: Vec<Pid> = (1..N).filter(|q| !late.contains(q)).collect();
        let xs: Vec<F> = t.iter().map(|&q| pts[q]).collect();
        let m = interpolate(&xs[..f + 1], &xs[f + 1..]);
        let syndrome = |e: &[F]| -> Vec<F> { m.chunks_exact(f + 1).zip(&t[f + 1..]).map(|(c, &q)| dot(c, &t[..f + 1].iter().map(|&u| e[u]).collect::<Vec<_>>()) - e[q]).collect() };
        let (s1, s2) = (syndrome(&d1), syndrome(&d2));
        on_degree += (0..crate::field::Q).filter(|&g| s1.iter().zip(&s2).all(|(&a, &b)| F(g) * a == b)).count();
    }
    assert_eq!(on_degree, 0);
}

/// Once the degree check holds on the members that are left, the square check's polynomial is
/// one fixed object: a wrong square is refused on every late set, and a right one accepted.
///
/// Party 0 puts errors on the rows of the blind and on the bit candidates, but only at three
/// honest members `S0`. If the adversary corrupts exactly `S0` late, the degree check passes on
/// the nine left (they hold true shares) and the square check opens `Z + Σ γ_m (x_m^2 - y_m)`
/// with the true rows, whose value at 0 is `γ_{m0}` times the error of the announced square: the
/// check refuses a wrong square at every challenge it is tried at, and accepts the right one. Any
/// other late set leaves a member with an error among the nine, and the degree check refuses.
#[test]
fn once_the_degree_check_holds_the_square_check_does_not_depend_on_who_is_left() {
    let (p, plan) = session();
    let f = p.f();
    let (k, _) = extraction(&plan);
    let sq = plan.square_blind_rows().unwrap();
    let s0: Vec<Pid> = vec![2, 7, 11];
    let d = random_errors(21);
    let parties = parties(&plan, &|t, c, j| if t == 0 && s0.contains(&j) && (c == 2 || c == sq.start / k + 1) { d[j] } else { F(0) });
    let degrees = [f, 2 * f];
    for tag in 0..8u8 {
        let basis = [1, 3, 4, 5, 6];
        let wrong = posts(&parties, &view(&plan, &parties, &basis, Some(100 + tag as usize), tag));
        let right = posts(&parties, &view(&plan, &parties, &basis, None, tag));
        assert_eq!(check_values(&plan, &check_round(&plan, &wrong, &s0, &degrees)), Err(CheckFailure::SquareCheck));
        assert_eq!(check_values(&plan, &check_round(&plan, &right, &s0, &degrees)), Ok(()));
        if tag == 0 {
            for late in late_sets().into_iter().filter(|l| *l != s0) {
                assert_eq!(check_values(&plan, &check_round(&plan, &right, &late, &degrees)), Err(CheckFailure::Degree { family: 0, target: 0 }), "late set {late:?}");
            }
        }
    }
}

/// The blind of the square check, as the members open it in an honest session: it lies on a
/// polynomial of degree exactly `2f` (in some coordinate) that is zero at 0, and every member's
/// share of it is `Σ_{i<f} x^(i+1) b_i(x)` of its rows. Fewer rows would give a polynomial of
/// lower degree, which leaves the opening linear equations in the bit candidates (the
/// uniformity argument at `Party::square_blind`).
#[test]
fn the_square_checks_blind_is_assembled_from_f_rows_of_degree_f() {
    let (p, plan) = session();
    let f = p.f();
    let parties = parties(&plan, &|_, _, _| F(0));
    let view = view(&plan, &parties, &[1, 2, 3, 4, 5], None, 3);
    let main = view.y.len();
    let pts: Vec<F> = (0..N).map(|q| plan.points[&q]).collect();
    let sq = plan.square_blind_rows().unwrap();
    let blind: Vec<Ext> = parties.iter().enumerate().map(|(j, party)| {
        let PostBody::Check { values, .. } = party.check(&view) else { panic!() };
        let unblinded = (0..main).fold(Ext::ZERO, |a, m| {
            let x = party.payload_rows(0)[m];
            a + view.gamma_sq[m].scale(x * x - view.y[m])
        });
        let assembled = party.payload_rows(0)[sq.start - BLIND..sq.end - BLIND].chunks_exact(BLIND).enumerate().fold(Ext::ZERO, |a, (i, b)| {
            let mut e = Ext::ZERO;
            e.0.copy_from_slice(b);
            a + e.scale(pts[j].pow(i as u16 + 1))
        });
        assert_eq!(values[1] - unblinded, assembled, "member {j}");
        assembled
    }).collect();
    // Degree at most 2f and zero at 0: the 2f + 1 first members fix it, the rest lie on it.
    let at = interpolate(&pts[..2 * f + 1], &[&[F(0)][..], &pts[2 * f + 1..]].concat());
    let rows: Vec<&[F]> = at.chunks_exact(2 * f + 1).collect();
    assert!(dot_base_ext(rows[0], &blind[..2 * f + 1]).is_zero());
    for (r, b) in rows[1..].iter().zip(&blind[2 * f + 1..]) {
        assert_eq!(&dot_base_ext(r, &blind[..2 * f + 1]), b);
    }
    // Not of degree 2f - 1: 2f points do not fix it.
    let lower = interpolate(&pts[..2 * f], &pts[2 * f..2 * f + 1]);
    assert_ne!(dot_base_ext(&lower, &blind[..2 * f]), blind[2 * f], "the blind has degree below 2f");
}
