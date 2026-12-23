// The test module src/tests_late.rs as it was run ONCE against the code before the repair of
// the square check's blind (family 1 dealt at degree 2f, checked by C2), on the commit before
// the one that adds this file. Its output is late-square-before.out. It does not compile against
// the code after the repair, which has no family 1; it is kept as the record of what failed.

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
        chain.push(Post { round: Round::Check, from: p, body: PostBody::Check { values, complaint: false } });
    }
    chain
}

/// The public view of a check round with challenges drawn from `tag`: the squares announced are
/// `x_m(0)^2`, computed from the shares of the members of `basis` (who hold true shares), except
/// that the square of candidate `wrong` is announced one too high.
fn view(plan: &Plan, parties: &[Party<'_>], basis: &[Pid], wrong: Option<usize>, tag: u8) -> PublicView {
    let main = plan.types[0].rows - BLIND - crate::release::Z_ELEMS;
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
        PostBody::Check { values, complaint: false } => values,
        _ => panic!("an honest party complained"),
    }).collect()
}

fn random_errors(seed: u64) -> Vec<F> {
    let mut rng = crate::tests::Rng(seed | 1);
    (0..N).map(|j| if j == 0 { F(0) } else { rng.nonzero() }).collect()
}


/// BEFORE THE REPAIR (run once on the code as it was; not part of the suite). The blind of the
/// square check is family 1, dealt at degree `2f` with secret zero, and checked by C2 (degree
/// `2f`, zero at 0). Party 0 puts random errors `δ1`, `δ2` on two chunks of family 1. With C2's
/// challenges on a line through two weights, C2 sees `V (g δ1 - δ2)` and passes on a set `T` of
/// nine at `g_T = λ_T(δ2) / λ_T(δ1)`; the square check, with the wrong square's weight in the
/// plane of `U1, U2`, passes on `T` at `λ_T(δ1) U1 + λ_T(δ2) U2`. So each late set has its own
/// passing challenge pair. This counts the pairs that `check_values` accepts with that late set,
/// and with no late set.
#[test]
fn before_the_repair_each_late_set_has_its_own_passing_challenge() {
    let (p, plan) = session();
    let f = p.f();
    let (k, coef) = extraction(&plan);
    assert_eq!(k, 9);
    assert_eq!(plan.types[1].rows, 26);
    let (d1, d2) = (random_errors(11), random_errors(12));
    let parties = parties(&plan, &|t, c, j| match (t, c) {
        (1, 1) => d1[j],
        (1, 2) => d2[j],
        _ => F(0),
    });
    let pts: Vec<F> = (0..N).map(|q| plan.points[&q]).collect();
    let lambda = |t: &[Pid], e: &[F]| -> F {
        let xs: Vec<F> = t.iter().map(|&q| pts[q]).collect();
        dot(&interpolate(&xs, &[F(0)]), &t.iter().map(|&q| e[q]).collect::<Vec<_>>())
    };
    let ext = |coords: &[(usize, F)]| -> Ext { let mut e = Ext::ZERO; for &(c, v) in coords { e.0[c] = v; } e };
    // Chunk 1 is rows 9..18 of family 1: rows 9..13 are coordinates 9..13 of C2's blind, rows
    // 13..18 the first five payload rows of C2 (coordinates 0..5 of the square check's blind).
    // Chunk 2 is rows 18..26: payload rows 5..13 of C2 (coordinates 5..13 of that blind).
    let w1 = ext(&(0..4).map(|i| (9 + i, coef[i])).collect::<Vec<_>>());
    let u1 = ext(&(0..5).map(|i| (i, coef[4 + i])).collect::<Vec<_>>());
    let u2 = ext(&(0..8).map(|i| (5 + i, coef[i])).collect::<Vec<_>>());
    let v = Ext::sample_shake(b"late-test-v", &[], 1)[0];
    let m0 = 100;
    let base = view(&plan, &parties, &[1, 2, 3, 4, 5], Some(m0), 1);
    let at = |g: F, gsq: Ext| -> PublicView {
        let mut w = base.clone();
        for i in 0..13 {
            w.gammas[1][i] = Ext::ZERO;
        }
        w.gammas[1][0] = (v.scale(g) - w1).scale(coef[4].inv());
        w.gammas[1][5] = v.scale(F(0) - coef[0].inv());
        w.gamma_sq[m0] = gsq;
        w
    };
    let degrees = [f, 2 * f, 2 * f];
    let (mut accepted, mut static_accepted) = (0, 0);
    let mut pairs = BTreeSet::new();
    for late in late_sets() {
        let t: Vec<Pid> = (1..N).filter(|q| !late.contains(q)).collect();
        let (l1, l2) = (lambda(&t, &d1), lambda(&t, &d2));
        let g = l2 * l1.inv();
        let gsq = u1.scale(l1) + u2.scale(l2);
        let honest = posts(&parties, &at(g, gsq));
        if check_values(&plan, &check_round(&plan, &honest, &late, &degrees)).is_ok() {
            accepted += 1;
            pairs.insert((g.0, gsq.0.iter().map(|x| x.0).collect::<Vec<_>>()));
        }
        if check_values(&plan, &check_round(&plan, &honest, &[], &degrees)).is_ok() {
            static_accepted += 1;
        }
    }
    println!("BEFORE: late sets 220; challenge pairs at which check_values accepts a wrong square with that late set: {accepted}; distinct pairs: {}; accepted with no late set: {static_accepted}", pairs.len());
    assert!(accepted == 220 && pairs.len() > 200 && static_accepted == 0);
}
