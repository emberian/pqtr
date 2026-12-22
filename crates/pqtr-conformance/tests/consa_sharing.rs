//! Sharing along a formula: `policy::Compiled` (new, distribute, plan, reconstruct) against
//! `leaf_paths`, `atom_at`, `sat`, `formula_sharing.wf`, `dist` and `recon`
//! (Formula_Sharing.thy), at the field and coordinates of the code (export theory
//! Conf_Formula). The model names a node by its path from the root and the code by its
//! preorder number; the export's `assign` (proved to be how `rcoef` hands out coefficients)
//! turns per-gate preorder lists into the model's assignment.
mod consa_util;
use consa_util::*;
use pqtr_conformance::{Reply, Req, Rng, Runner};
use pqtr_sched::conformance::{Compiled, MAX_X, Word};
use pqtr_sched::{Error, Formula};
use std::collections::BTreeSet;

const NEEDS: &[&str] = &[
    "f_wf",
    "f_sat",
    "f_leaf_paths",
    "f_leaf_atoms",
    "f_gate_ks",
    "f_dist",
    "f_recon",
];
const SIZES: &[usize] = &[5, 3, 7];

fn toks(f: &Formula) -> Vec<usize> {
    let mut t = vec![];
    tokens(f, &mut t);
    t
}

fn model_wf(r: &mut Runner, f: &Formula) -> bool {
    r.ints(with_formula(Req::new("f_wf"), &toks(f)).as_str())[0] == 1
}

fn pairs(reply: &str) -> Vec<(usize, usize)> {
    let mut r = Reply::new(reply);
    let v = r.list(|r| (r.int() as usize, r.int() as usize));
    r.end();
    v
}

/// The fixed shapes: thresholds 1 and fan-out, a member at several leaves, nesting.
fn shapes() -> Vec<Formula> {
    let m = Formula::member;
    vec![
        Formula::roster(0, 1, 5),
        Formula::roster(0, 5, 5),
        Formula::roster(2, 4, 7),
        Formula::any(vec![m(1, 2)]),
        Formula::all(vec![m(0, 0), m(0, 0), m(0, 0)]),
        Formula::threshold(
            2,
            vec![
                m(0, 1),
                Formula::all(vec![m(0, 1), m(1, 0)]),
                m(0, 1),
                m(2, 6),
            ],
        ),
        Formula::threshold(
            2,
            vec![
                Formula::roster(0, 3, 5),
                Formula::any(vec![m(1, 0), Formula::roster(2, 2, 7)]),
                Formula::all(vec![
                    m(1, 1),
                    Formula::threshold(2, vec![m(0, 4), m(2, 0), m(1, 2)]),
                ]),
            ],
        ),
    ]
}

fn chain(depth: usize) -> Formula {
    (0..depth).fold(Formula::member(0, 0), |f, _| Formula::any(vec![f]))
}

/// What `Compiled::new` accepts is what `wf` accepts, inside the code's size limits; its
/// leaves and gates are the model's, in the model's order.
#[test]
fn structure_agrees() {
    let Some(mut r) = Runner::start(NEEDS) else {
        return;
    };
    let mut rng = Rng::new(0xa5a_0001);
    let mut cases = shapes();
    cases.extend((0..150).map(|_| random_formula(&mut rng, SIZES, 4, 5)));
    cases.retain(|f| matches!(f, Formula::Threshold { .. }));
    for f in &cases {
        let c = Compiled::new(f, SIZES).unwrap();
        let t = toks(f);
        // The policy bytes the code writes are this formula.
        assert_eq!(tokens_of_encoding(c.encoding()), t, "{f:?}");
        assert!(model_wf(&mut r, f), "{f:?}");
        let atoms = pairs(&r.call(with_formula(Req::new("f_leaf_atoms"), &t).as_str()));
        assert_eq!(atoms, c.leaves(), "{f:?}");
        let ks = r.ints(with_formula(Req::new("f_gate_ks"), &t).as_str());
        let ks: Vec<usize> = ks[1..].iter().map(|&k| k as usize).collect();
        assert_eq!(ks, c.gate_thresholds(), "{f:?}");
        let (leaf_paths, _) = paths(f);
        let got = read_vectors(&r.call(with_formula(Req::new("f_leaf_paths"), &t).as_str()));
        let got: Vec<Vec<usize>> = got
            .iter()
            .map(|p| p.iter().map(|&i| i as usize).collect())
            .collect();
        assert_eq!(got, leaf_paths, "{f:?}");
    }
    // Thresholds outside 1..=fan-out: both refuse.
    let m = Formula::member;
    for bad in [
        Formula::threshold(0, vec![m(0, 0)]),
        Formula::threshold(2, vec![m(0, 0)]),
        Formula::threshold(1, vec![]),
        Formula::threshold(0, vec![]),
        Formula::all(vec![m(0, 0), Formula::threshold(3, vec![m(0, 1), m(0, 2)])]),
    ] {
        assert_eq!(
            Compiled::new(&bad, SIZES).err(),
            Some(Error::InvalidAccess),
            "{bad:?}"
        );
        assert!(!model_wf(&mut r, &bad), "{bad:?}");
    }
    // The widest gate both accept, and one child more.
    let wide = |n: usize| Formula::threshold(2, vec![m(0, 0); n]);
    assert!(Compiled::new(&wide(MAX_X), SIZES).is_ok());
    assert!(model_wf(&mut r, &wide(MAX_X)));
    assert_eq!(
        Compiled::new(&wide(MAX_X + 1), SIZES).err(),
        Some(Error::InvalidAccess)
    );
    assert!(!model_wf(&mut r, &wide(MAX_X + 1)));
}

/// Limits of the code that the model's `wf` does not have: nesting beyond 32 gates, a member
/// outside its roster, more than 65536 leaves. The model accepts these formulas.
#[test]
fn code_limits_beyond_wf() {
    let Some(mut r) = Runner::start(NEEDS) else {
        return;
    };
    assert!(Compiled::new(&chain(32), SIZES).is_ok());
    assert_eq!(
        Compiled::new(&chain(33), SIZES).err(),
        Some(Error::InvalidAccess)
    );
    assert!(model_wf(&mut r, &chain(32)) && model_wf(&mut r, &chain(33)));
    let outside = Formula::any(vec![Formula::member(1, 3)]);
    assert_eq!(
        Compiled::new(&outside, SIZES).err(),
        Some(Error::InvalidAccess)
    );
    assert!(model_wf(&mut r, &outside));
}

fn model_dist(r: &mut Runner, f: &Formula, key: &Word, coeffs: &[Vec<Word>]) -> Vec<Word> {
    let mut req = with_formula(Req::new("f_dist"), &toks(f))
        .list(limbs(key))
        .tok(coeffs.len());
    for gate in coeffs {
        req = req.lists(gate.iter().map(limbs));
    }
    read_vectors(&r.call(req.as_str()))
        .iter()
        .map(|v| word_of(v))
        .collect()
}

fn code_dist(c: &Compiled, key: &Word, coeffs: &[Vec<Word>]) -> Vec<Word> {
    let mut asked = vec![];
    let out = c
        .distribute(key, &mut |g, m| {
            asked.push(g);
            assert_eq!(coeffs[g].len(), m);
            coeffs[g].clone()
        })
        .unwrap();
    // Each gate is asked once, in preorder.
    assert_eq!(asked, (0..coeffs.len()).collect::<Vec<_>>());
    out
}

fn random_coeffs(rng: &mut Rng, c: &Compiled) -> Vec<Vec<Word>> {
    c.gate_thresholds()
        .iter()
        .map(|&k| (0..k - 1).map(|_| random_word(rng)).collect())
        .collect()
}

/// `distribute` gives every leaf the share `dist` gives it.
#[test]
fn distribution_agrees() {
    let Some(mut r) = Runner::start(NEEDS) else {
        return;
    };
    let mut rng = Rng::new(0xa5a_0002);
    let mut cases = shapes();
    cases.push(chain(32));
    cases.extend((0..120).map(|_| random_formula(&mut rng, SIZES, 4, 5)));
    let mut controls = 0;
    for f in &cases {
        let c = Compiled::new(f, SIZES).unwrap();
        let key = random_word(&mut rng);
        let coeffs = random_coeffs(&mut rng, &c);
        let code = code_dist(&c, &key, &coeffs);
        match f {
            // The code wraps a lone member in a 1-of-1 gate; the model's bare atom receives
            // the root secret, and so does that gate's only child.
            Formula::Member { .. } => {
                assert_eq!(model_dist(&mut r, f, &key, &[]), vec![key]);
                assert_eq!(code, vec![key]);
            }
            _ => assert_eq!(code, model_dist(&mut r, f, &key, &coeffs), "{f:?}"),
        }
        // Control: one changed limb in the root gate's top coefficient changes every share
        // under the root (every coordinate is nonzero).
        if let Some(last) = coeffs[0].last() {
            let mut other = coeffs.clone();
            let mut w = *last;
            w[0] ^= 1;
            *other[0].last_mut().unwrap() = w;
            let moved = model_dist(&mut r, f, &key, &other);
            assert!(
                moved.iter().zip(&code).all(|(a, b)| a != b),
                "control {f:?}"
            );
            controls += 1;
        }
    }
    assert!(controls > 40);
}

fn model_sat(r: &mut Runner, f: &Formula, open: &BTreeSet<(usize, usize)>) -> bool {
    let mut req = Req::new("f_sat").tok(open.len());
    for (a, b) in open {
        req = req.tok(a).tok(b);
    }
    r.ints(with_formula(req, &toks(f)).as_str())[0] == 1
}

fn model_recon(
    r: &mut Runner,
    f: &Formula,
    open: &BTreeSet<(usize, usize)>,
    shares: &[Word],
) -> Word {
    let mut req = Req::new("f_recon").tok(16).tok(open.len());
    for (a, b) in open {
        req = req.tok(a).tok(b);
    }
    let req = with_formula(req, &toks(f)).lists(shares.iter().map(limbs));
    let got = r.call(req.as_str());
    let mut got = Reply::new(&got);
    let w = word_of(&got.ints());
    got.end();
    w
}

/// One comparison: the members in `open` have released. The plan exists exactly when `sat`
/// holds; with it, the code's reconstruction from `shares` (any words) is `recon`.
fn check_open(
    r: &mut Runner,
    f: &Formula,
    c: &Compiled,
    open: &BTreeSet<(usize, usize)>,
    shares: &[Word],
) -> Option<Word> {
    let have: Vec<bool> = c.leaves().iter().map(|l| open.contains(l)).collect();
    let plan = c.plan(&have);
    assert_eq!(plan.is_some(), model_sat(r, f, open), "{f:?} open {open:?}");
    let plan = plan?;
    assert!(plan.leaves().iter().all(|&l| have[l]));
    let given: Vec<Option<Word>> = shares
        .iter()
        .zip(&have)
        .map(|(s, &h)| h.then_some(*s))
        .collect();
    let code = c.reconstruct(&plan, &given).unwrap();
    assert_eq!(code, model_recon(r, f, open, shares), "{f:?} open {open:?}");
    // The plan reads only its own leaves: the rest may be absent.
    let mut only = vec![None; shares.len()];
    plan.leaves()
        .iter()
        .for_each(|&l| only[l] = Some(shares[l]));
    assert_eq!(c.reconstruct(&plan, &only).unwrap(), code);
    Some(code)
}

/// `plan` and `reconstruct` against `sat` and `recon`: random formulas and member sets, with
/// arbitrary words at the leaves, so that the choice of children (the first k satisfied ones,
/// in order) shows in the value.
#[test]
fn opening_agrees() {
    let Some(mut r) = Runner::start(NEEDS) else {
        return;
    };
    let mut rng = Rng::new(0xa5a_0003);
    let mut cases = shapes();
    cases.extend((0..100).map(|_| random_formula(&mut rng, SIZES, 4, 5)));
    cases.retain(|f| matches!(f, Formula::Threshold { .. }));
    let (mut opened, mut closed) = (0, 0);
    for f in &cases {
        let c = Compiled::new(f, SIZES).unwrap();
        let members: BTreeSet<(usize, usize)> = c.leaves().iter().copied().collect();
        let members: Vec<_> = members.into_iter().collect();
        let key = random_word(&mut rng);
        let coeffs = random_coeffs(&mut rng, &c);
        let dealt = code_dist(&c, &key, &coeffs);
        for round in 0..6 {
            let open: BTreeSet<(usize, usize)> = match round {
                0 => members.iter().copied().collect(),
                1 => BTreeSet::new(),
                _ => members
                    .iter()
                    .copied()
                    .filter(|_| rng.below(3) != 0)
                    .collect(),
            };
            // The dealt shares give back the key.
            if let Some(k) = check_open(&mut r, f, &c, &open, &dealt) {
                assert_eq!(k, key, "{f:?}");
            }
            // Arbitrary words: both sides interpolate the same points.
            let junk: Vec<Word> = dealt.iter().map(|_| random_word(&mut rng)).collect();
            match check_open(&mut r, f, &c, &open, &junk) {
                Some(_) => opened += 1,
                None => closed += 1,
            }
        }
    }
    assert!(opened > 100 && closed > 100, "{opened} {closed}");
}

/// A gate with exactly k satisfied children opens and with k - 1 does not; with more than k,
/// the first k in order are read.
#[test]
fn threshold_edge_and_child_order() {
    let Some(mut r) = Runner::start(NEEDS) else {
        return;
    };
    let mut rng = Rng::new(0xa5a_0004);
    for (k, n) in [(1usize, 1usize), (1, 4), (2, 2), (3, 5), (5, 5), (4, 7)] {
        let f = Formula::roster(2, k, n);
        let c = Compiled::new(&f, SIZES).unwrap();
        let junk: Vec<Word> = (0..n).map(|_| random_word(&mut rng)).collect();
        for _ in 0..8 {
            let order = rng.subset(n, n);
            let at = |m: usize| {
                order[..m]
                    .iter()
                    .map(|&p| (2usize, p))
                    .collect::<BTreeSet<_>>()
            };
            assert!(check_open(&mut r, &f, &c, &at(k - 1), &junk).is_none());
            let exact = check_open(&mut r, &f, &c, &at(k), &junk).unwrap();
            if k < n {
                let all = check_open(&mut r, &f, &c, &at(n), &junk).unwrap();
                // With every child open the first k positions are read, whatever came first.
                let first: BTreeSet<_> = (0..k).map(|p| (2usize, p)).collect();
                assert_eq!(all, check_open(&mut r, &f, &c, &first, &junk).unwrap());
                // Control: the model on another k children gives another value, so the
                // agreement above depends on which children are chosen.
                let last: BTreeSet<_> = (n - k..n).map(|p| (2usize, p)).collect();
                assert_ne!(all, model_recon(&mut r, &f, &last, &junk));
                let _ = exact;
            }
        }
    }
    // A member at several leaves opens all of them: 2 of [a, (a and b), a, c] with a alone.
    let m = Formula::member;
    let f = Formula::threshold(
        2,
        vec![
            m(0, 1),
            Formula::all(vec![m(0, 1), m(1, 0)]),
            m(0, 1),
            m(2, 6),
        ],
    );
    let c = Compiled::new(&f, SIZES).unwrap();
    let junk: Vec<Word> = (0..5).map(|_| random_word(&mut rng)).collect();
    let a: BTreeSet<_> = [(0usize, 1usize)].into();
    assert!(check_open(&mut r, &f, &c, &a, &junk).is_some());
    let b: BTreeSet<_> = [(1usize, 0usize), (2, 6)].into();
    assert!(check_open(&mut r, &f, &c, &b, &junk).is_none());
}
