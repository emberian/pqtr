//! The dealer count and the choice of signs: `params::privacy_threshold`, `dkg::signed_norm2`
//! and `dkg::choose_signs` against `privacy_threshold` (TSKE_Dealers.thy) and `ssum`, `passes`,
//! `chosen` (TSKE_Signs.thy).
//!
//! The model leaves the projection and the test `small` as parameters. They are fixed in
//! Conf_TSKE.thy as the code has them: a dealer's contribution is its published projection,
//! and a signed sum is small if, reduced modulo q to (-q/2, q/2], its squared norm is at most
//! the bound. The modulus, the number of rows, the bound and the number of candidates are
//! passed from the code's constants.
mod tske_util;
use pqtr_conformance::{Reply, Req, Rng, Runner};
use pqtr_core::{Hash, keccak};
use pqtr_tske::dkg::{Signs, choose_signs, signed_norm2};
use pqtr_tske::params::{AGG2, CANDIDATES, Q, ROWS, Seat, Setup, privacy_threshold};

const NEEDS: &[&str] = &["tk_privacy", "tk_ssum", "tk_passes", "tk_chosen"];

#[test]
fn privacy_threshold_agrees() {
    let Some(mut r) = Runner::start(NEEDS) else {
        return;
    };
    for n in (0..=40usize).chain([100, 2000, 16384]) {
        for dealers in (0..=n.min(45) + 2).chain([n, n + 1]) {
            let f = n.saturating_sub(1) / 3;
            let model = r.ints(Req::new("tk_privacy").tok(f).tok(dealers).as_str())[0];
            assert_eq!(
                model,
                privacy_threshold(n, dealers) as i128,
                "n = {n}, dealers = {dealers}"
            );
        }
    }
}

type Projections = Vec<(Seat, Vec<i32>)>;

fn borrowed(p: &Projections) -> Vec<(Seat, &[i32])> {
    p.iter().map(|(s, v)| (*s, v.as_slice())).collect()
}

/// The request both model commands take: per candidate one flag per dealer (1: the dealer
/// enters with a plus), then the projections, in the order of `projections`.
fn request(
    cmd: &str,
    setup: &Setup,
    seed: &Hash,
    slot: usize,
    candidates: usize,
    bound: u64,
    p: &Projections,
) -> Req {
    let signs: Vec<Vec<u8>> = (0..candidates)
        .map(|cand| {
            let s = Signs::derive(setup, seed, slot, cand);
            p.iter().map(|(seat, _)| !s.negative(*seat) as u8).collect()
        })
        .collect();
    Req::new(cmd)
        .tok(ROWS)
        .tok(Q)
        .tok(bound)
        .lists(signs)
        .lists(p.iter().map(|(_, v)| v.clone()))
}

fn model_chosen(
    r: &mut Runner,
    setup: &Setup,
    seed: &Hash,
    slot: usize,
    bound: u64,
    p: &Projections,
) -> Option<usize> {
    let reply = r.call(request("tk_chosen", setup, seed, slot, CANDIDATES, bound, p).as_str());
    let mut reply = Reply::new(&reply);
    let c = reply.opt(|x| x.int() as usize);
    reply.end();
    c
}

fn check(
    r: &mut Runner,
    setup: &Setup,
    seed: &Hash,
    slot: usize,
    p: &Projections,
    what: &str,
) -> Option<usize> {
    let code = choose_signs(setup, seed, slot, &borrowed(p));
    let model = model_chosen(r, setup, seed, slot, AGG2, p);
    assert_eq!(model, code.as_ref().map(|(c, _)| *c), "{what}");
    if let Some((c, signs)) = &code {
        assert_eq!(
            *signs,
            Signs::derive(setup, seed, slot, *c),
            "{what}: the signs returned are the candidate's"
        );
    }
    model
}

/// A vector whose squared norm is exactly `norm2`, largest entries first.
fn of_norm2(mut norm2: u64) -> Vec<i32> {
    let mut v = vec![0i32; ROWS];
    for x in v.iter_mut() {
        let root = (norm2 as f64).sqrt() as u64;
        let root = (root.saturating_sub(1)..=root + 1)
            .rev()
            .find(|a| a * a <= norm2)
            .unwrap();
        *x = root as i32;
        norm2 -= root * root;
    }
    assert_eq!(norm2, 0);
    v
}

fn random(rng: &mut Rng, spread: u64) -> Vec<i32> {
    (0..ROWS)
        .map(|_| rng.below(2 * spread + 1) as i32 - spread as i32)
        .collect()
}

#[test]
fn chosen_candidate_agrees() {
    let Some(mut r) = Runner::start(NEEDS) else {
        return;
    };
    let (setup, _) = tske_util::setup("signs", 7, 2, 2);
    let seed = keccak(&[b"conformance-signs"]);
    let mut rng = Rng::new(0x5169_0001);
    // Nobody deals: the empty sum is small.
    assert_eq!(
        check(&mut r, &setup, &seed, 0, &vec![], "no dealer"),
        Some(0)
    );
    // Small projections: the first candidate passes.
    let small: Projections = (0..7).map(|s| (s, random(&mut rng, 40))).collect();
    assert_eq!(check(&mut r, &setup, &seed, 0, &small, "small"), Some(0));
    // One dealer exactly at the bound, and one past it (the sign does not matter).
    assert_eq!(
        check(
            &mut r,
            &setup,
            &seed,
            1,
            &vec![(3, of_norm2(AGG2))],
            "at the bound"
        ),
        Some(0)
    );
    assert_eq!(
        check(
            &mut r,
            &setup,
            &seed,
            1,
            &vec![(3, of_norm2(AGG2 + 1))],
            "past the bound"
        ),
        None
    );
    // Two dealers with the same long vector: only opposite signs pass.
    let long = of_norm2(AGG2 / 2 + 7);
    for (slot, seats) in [(0usize, [0 as Seat, 1]), (1, [2, 6]), (0, [5, 3])] {
        let p: Projections = seats.iter().map(|&s| (s, long.clone())).collect();
        let c = check(&mut r, &setup, &seed, slot, &p, "two aligned dealers")
            .expect("some candidate separates them");
        let signs = Signs::derive(&setup, &seed, slot, c);
        assert_ne!(signs.negative(seats[0]), signs.negative(seats[1]));
    }
    // Five aligned dealers, each a third of the bound in squared norm: a candidate passes
    // only when the signs nearly cancel.
    let third = of_norm2(AGG2 / 3);
    let p: Projections = [0, 1, 2, 4, 6]
        .iter()
        .map(|&s| (s, third.clone()))
        .collect();
    check(&mut r, &setup, &seed, 1, &p, "five aligned dealers");
    // Entries at the edge of the centred range: sums wrap modulo q on both sides.
    let half = (Q / 2) as i32;
    let p: Projections = vec![(0, vec![half; ROWS]), (1, vec![half; ROWS])];
    check(&mut r, &setup, &seed, 0, &p, "entries at q/2");
    let p: Projections = vec![
        (0, vec![half; ROWS]),
        (1, vec![half + 1; ROWS]),
        (2, vec![-half; ROWS]),
    ];
    check(&mut r, &setup, &seed, 0, &p, "entries around q/2");
    // Seeded: dealers of mixed length, among them aligned pairs.
    for case in 0..24 {
        let dealers = 1 + rng.below(7) as usize;
        let mut seats = rng.subset(7, dealers);
        seats.sort();
        let base = random(&mut rng, 3000);
        let p: Projections = seats
            .iter()
            .map(|&s| {
                let v = match rng.below(3) {
                    0 => random(&mut rng, 60),
                    1 => base.clone(),
                    _ => random(&mut rng, 2500),
                };
                (s as Seat, v)
            })
            .collect();
        check(
            &mut r,
            &setup,
            &seed,
            case % 2,
            &p,
            &format!("seeded case {case}"),
        );
    }
}

/// Candidate by candidate: the model's `passes` is the code's norm test, and the signed sum
/// is the model's `ssum` row by row.
#[test]
fn every_candidate_agrees() {
    let Some(mut r) = Runner::start(NEEDS) else {
        return;
    };
    let (setup, _) = tske_util::setup("signs", 7, 2, 2);
    let seed = keccak(&[b"conformance-signs"]);
    let third = of_norm2(AGG2 / 3);
    let p: Projections = [0, 1, 2, 4, 6]
        .iter()
        .map(|&s| (s, third.clone()))
        .collect();
    let reply = r.call(request("tk_passes", &setup, &seed, 0, 32, AGG2, &p).as_str());
    let mut reply = Reply::new(&reply);
    let model = reply.list(|x| x.flag());
    reply.end();
    let code: Vec<bool> = (0..32)
        .map(|c| signed_norm2(&Signs::derive(&setup, &seed, 0, c), &borrowed(&p)) <= AGG2)
        .collect();
    assert_eq!(model, code);
    assert!(
        code.contains(&true) && code.contains(&false),
        "both verdicts occur"
    );
    // One row of a signed sum, without the reduction: a single-row projection whose signed
    // norm is the square of the model's signed sum.
    let mut rng = Rng::new(0x5169_0002);
    for cand in 0..8 {
        let signs = Signs::derive(&setup, &seed, 1, cand);
        let xs: Vec<i32> = (0..7).map(|_| rng.below(601) as i32 - 300).collect();
        let flags: Vec<u8> = (0..7).map(|s| !signs.negative(s) as u8).collect();
        let sum = r.ints(Req::new("tk_ssum").list(flags).list(xs.clone()).as_str())[0];
        let rows: Projections = xs
            .iter()
            .enumerate()
            .map(|(s, &x)| (s as Seat, vec![x]))
            .collect();
        assert_eq!(
            (sum * sum) as u64,
            signed_norm2(&signs, &borrowed(&rows)),
            "candidate {cand}"
        );
    }
}

/// Controls. With the bound one lower, the dealer exactly at the bound no longer passes in
/// the model while it does in the code. With one dealer's signs flipped in what the model is
/// given, two aligned dealers are separated by a different candidate.
#[test]
fn control_changed_bound_or_signs_disagree() {
    let Some(mut r) = Runner::start(NEEDS) else {
        return;
    };
    let (setup, _) = tske_util::setup("signs", 7, 2, 2);
    let seed = keccak(&[b"conformance-signs"]);
    let at: Projections = vec![(3, of_norm2(AGG2))];
    let code = choose_signs(&setup, &seed, 1, &borrowed(&at)).map(|(c, _)| c);
    assert_eq!(code, Some(0));
    assert_eq!(model_chosen(&mut r, &setup, &seed, 1, AGG2 - 1, &at), None);

    let long = of_norm2(AGG2 / 2 + 7);
    let p: Projections = vec![(0, long.clone()), (1, long)];
    let code = choose_signs(&setup, &seed, 0, &borrowed(&p))
        .map(|(c, _)| c)
        .unwrap();
    let flipped: Vec<Vec<u8>> = (0..CANDIDATES)
        .map(|cand| {
            let s = Signs::derive(&setup, &seed, 0, cand);
            vec![!s.negative(0) as u8, s.negative(1) as u8]
        })
        .collect();
    let req = Req::new("tk_chosen")
        .tok(ROWS)
        .tok(Q)
        .tok(AGG2)
        .lists(flipped)
        .lists(p.iter().map(|(_, v)| v.clone()));
    let reply = r.call(req.as_str());
    let mut reply = Reply::new(&reply);
    assert_ne!(reply.opt(|x| x.int() as usize), Some(code));
}
