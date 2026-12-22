//! Reconstruction with errors and erasures over GF(3329).
//!
//! The model's decoder (`rs_decode`, `vec_decode` of Availability.thy) is a definite
//! description: the polynomial of degree at most d with `d + 2e < m`, where the board shows m
//! values and e of them are off it. The runner computes it by a search that the export theory
//! proves returns that polynomial when there is one and nothing when there is none
//! (`rs_search_sound`, `rs_search_complete`). The code's decoders are Berlekamp–Massey
//! (`rs_decode_row_f`) and the joint decoder of release (`decode_columns`). They must return
//! the same values and name the same positions, and fail on exactly the same boards.
use pqtr_conformance::{Reply, Req, Rng, Runner};
use pqtr_mpc::conformance::decode_columns;
use pqtr_mpc::field::{F, Q};
use pqtr_mpc::sharing::{dot, interpolate, rs_decode_row_f};

const NEEDS: &[&str] = &["rs_decode", "vec_decode", "lagrange"];

type Decoding = Option<(Vec<u16>, Vec<usize>)>;

fn read_decoding(reply: &mut Reply) -> Decoding {
    reply.opt(|r| {
        let vals = r.ints().into_iter().map(|v| v as u16).collect();
        let bad = r.ints().into_iter().map(|v| v as usize).collect();
        (vals, bad)
    })
}

fn opt_tokens(v: &Option<u16>) -> String {
    match v {
        None => "0".into(),
        Some(v) => format!("1 {v}"),
    }
}

/// The model's decoding of a board: `board[j]` is shown at `xs[j]`.
fn model_row(
    r: &mut Runner,
    xs: &[u16],
    d: usize,
    board: &[Option<u16>],
    targets: &[u16],
) -> Decoding {
    let req = Req::new("rs_decode")
        .list(xs)
        .tok(d)
        .list(board.iter().map(opt_tokens))
        .list(targets);
    let reply = r.call(req.as_str());
    let mut reply = Reply::new(&reply);
    let out = read_decoding(&mut reply);
    reply.end();
    out
}

/// The code's decoding of the values present. Positions are those of `board`.
fn code_row(xs: &[u16], d: usize, board: &[Option<u16>], targets: &[u16]) -> Decoding {
    let present: Vec<usize> = (0..board.len()).filter(|&j| board[j].is_some()).collect();
    let pxs: Vec<F> = present.iter().map(|&j| F(xs[j])).collect();
    let row: Vec<F> = present.iter().map(|&j| F(board[j].unwrap())).collect();
    let targets: Vec<F> = targets.iter().map(|&t| F(t)).collect();
    let (vals, bad) = rs_decode_row_f(&pxs, d + 1, &targets, &row)?;
    Some((
        vals.iter().map(|v| v.0).collect(),
        bad.iter().map(|&i| present[i]).collect(),
    ))
}

fn eval(coeffs: &[u16], x: u16) -> u16 {
    coeffs
        .iter()
        .rev()
        .fold(F(0), |acc, &c| acc * F(x) + F(c))
        .0
}

fn field(rng: &mut Rng) -> u16 {
    rng.below(Q as u64) as u16
}

fn poly(rng: &mut Rng, d: usize) -> Vec<u16> {
    (0..=d).map(|_| field(rng)).collect()
}

/// `n` distinct nonzero points: `1..=n`, or scattered.
fn points(rng: &mut Rng, n: usize) -> Vec<u16> {
    if rng.coin() {
        (1..=n as u16).collect()
    } else {
        let mut xs = std::collections::BTreeSet::new();
        while xs.len() < n {
            xs.insert(rng.range(1, Q as u64) as u16);
        }
        let mut xs: Vec<u16> = xs.into_iter().collect();
        rng.shuffle(&mut xs);
        xs
    }
}

fn check_row(r: &mut Runner, xs: &[u16], d: usize, board: &[Option<u16>], what: &str) -> Decoding {
    let targets = [0, 1, 3328];
    let want = model_row(r, xs, d, board, &targets);
    let got = code_row(xs, d, board, &targets);
    assert_eq!(got, want, "{what}: xs = {xs:?}, d = {d}, board = {board:?}");
    want
}

/// A codeword with `e` wrong values and `a` missing ones, for every count around the radius.
#[test]
fn errors_up_to_and_past_the_radius() {
    let Some(mut r) = Runner::start(NEEDS) else {
        return;
    };
    let mut rng = Rng::new(0xdec0_0001);
    let (mut inside, mut outside) = (0, 0);
    for case in 0..400 {
        let n = rng.range(1, 12) as usize;
        let d = rng.below(n as u64) as usize;
        let xs = points(&mut rng, n);
        let p = poly(&mut rng, d);
        let missing = rng.below((n - d) as u64) as usize;
        let m = n - missing;
        // d + 2e < m holds up to this e
        let radius = (m - d - 1) / 2;
        let e = (radius + rng.below(3) as usize).saturating_sub(1).min(m);
        let mut board: Vec<Option<u16>> = xs.iter().map(|&x| Some(eval(&p, x))).collect();
        let touched = rng.subset(n, missing + e);
        for &j in &touched[..missing] {
            board[j] = None;
        }
        for &j in &touched[missing..] {
            board[j] = Some((board[j].unwrap() + rng.range(1, Q as u64) as u16) % Q);
        }
        let out = check_row(&mut r, &xs, d, &board, &format!("case {case}"));
        if e <= radius {
            // inside the radius the decoding is p and the wrong positions are the touched ones
            let (vals, bad) = out.expect("inside the radius");
            assert_eq!(vals, [eval(&p, 0), eval(&p, 1), eval(&p, 3328)]);
            let mut wrong = touched[missing..].to_vec();
            wrong.sort_unstable();
            assert_eq!(bad, wrong);
            inside += 1;
        } else {
            outside += 1;
        }
    }
    assert!(
        inside > 100 && outside > 50,
        "{inside} inside, {outside} outside"
    );
}

/// The wrong values lie on a second polynomial of the same degree, so past the radius the
/// board may be within the radius of that one instead, or of neither.
#[test]
fn two_codewords_on_one_board() {
    let Some(mut r) = Runner::start(NEEDS) else {
        return;
    };
    let mut rng = Rng::new(0xdec0_0002);
    let (mut first, mut second, mut neither) = (0, 0, 0);
    for case in 0..300 {
        let n = rng.range(3, 12) as usize;
        let d = rng.below((n - 1) as u64) as usize;
        let xs = points(&mut rng, n);
        let p = poly(&mut rng, d);
        let q = poly(&mut rng, d);
        let how_many = rng.below(n as u64 + 1) as usize;
        let from_q = rng.subset(n, how_many);
        let board: Vec<Option<u16>> = (0..n)
            .map(|j| Some(eval(if from_q.contains(&j) { &q } else { &p }, xs[j])))
            .collect();
        match check_row(&mut r, &xs, d, &board, &format!("case {case}")) {
            Some((vals, _)) if vals[0] == eval(&p, 0) && p[0] != q[0] => first += 1,
            Some((vals, _)) if vals[0] == eval(&q, 0) => second += 1,
            Some(_) => {}
            None => neither += 1,
        }
    }
    assert!(
        first > 20 && second > 20 && neither > 20,
        "{first} {second} {neither}"
    );
}

/// Exactly at the radius and one past it, for every n and d of a small range, with the wrong
/// values at the first positions, the last, and spread.
#[test]
fn the_radius_is_exact() {
    let Some(mut r) = Runner::start(NEEDS) else {
        return;
    };
    let mut rng = Rng::new(0xdec0_0003);
    for n in 1..=10usize {
        for d in 0..n {
            let xs: Vec<u16> = (1..=n as u16).collect();
            let p = poly(&mut rng, d);
            let radius = (n - d - 1) / 2;
            for e in [radius, radius + 1] {
                if e > n {
                    continue;
                }
                let spread: Vec<usize> = (0..e).map(|i| i * n / e.max(1)).collect();
                for wrong in [(0..e).collect::<Vec<_>>(), (n - e..n).collect(), spread] {
                    let mut board: Vec<Option<u16>> =
                        xs.iter().map(|&x| Some(eval(&p, x))).collect();
                    for &j in &wrong {
                        board[j] = Some((board[j].unwrap() + 1) % Q);
                    }
                    let out = check_row(&mut r, &xs, d, &board, "radius");
                    if e == radius {
                        assert_eq!(out.map(|o| o.1), Some(wrong), "n = {n}, d = {d}");
                    }
                }
            }
        }
    }
}

/// Negative control: the two sides are given boards that differ in one shown value, inside
/// the radius, and must then disagree about which positions are wrong.
#[test]
fn a_changed_board_is_seen() {
    let Some(mut r) = Runner::start(NEEDS) else {
        return;
    };
    let mut rng = Rng::new(0xdec0_0004);
    for _ in 0..40 {
        let n = rng.range(4, 12) as usize;
        let d = rng.below((n - 3) as u64) as usize;
        let xs: Vec<u16> = (1..=n as u16).collect();
        let p = poly(&mut rng, d);
        let board: Vec<Option<u16>> = xs.iter().map(|&x| Some(eval(&p, x))).collect();
        let mut other = board.clone();
        let j = rng.below(n as u64) as usize;
        other[j] = Some((other[j].unwrap() + 1) % Q);
        let model = model_row(&mut r, &xs, d, &other, &[0]);
        let code = code_row(&xs, d, &board, &[0]);
        assert_eq!(model, Some((vec![eval(&p, 0)], vec![j])));
        assert_eq!(code, Some((vec![eval(&p, 0)], vec![])));
    }
}

/// The joint decoder of release against the model's vector decoder: a vote is a vector, and
/// each coordinate is decoded within its own radius.
#[test]
fn vector_boards_agree() {
    let Some(mut r) = Runner::start(NEEDS) else {
        return;
    };
    let mut rng = Rng::new(0xdec0_0005);
    let (mut decoded, mut refused, mut split) = (0, 0, 0);
    for case in 0..250 {
        let n = rng.range(2, 11) as usize;
        let d = rng.below((n - 1) as u64) as usize;
        let w = rng.range(1, 5) as usize;
        let xs = points(&mut rng, n);
        let polys: Vec<Vec<u16>> = (0..w).map(|_| poly(&mut rng, d)).collect();
        let mut cols: Vec<Vec<u16>> = xs
            .iter()
            .map(|&x| polys.iter().map(|p| eval(p, x)).collect())
            .collect();
        let radius = (n - d - 1) / 2;
        // Three shapes: whole votes wrong (jointly within or past the radius); each coordinate
        // wrong at its own positions, so that the union is past the radius and no coordinate is;
        // one coordinate past the radius.
        let shape = case % 3;
        let mut union = std::collections::BTreeSet::new();
        if shape == 0 {
            let e = rng.below(radius as u64 + 2) as usize;
            for j in rng.subset(n, e.min(n)) {
                for m in 0..w {
                    if m == 0 || rng.coin() {
                        cols[j][m] = (cols[j][m] + rng.range(1, Q as u64) as u16) % Q;
                    }
                }
                union.insert(j);
            }
        } else {
            for m in 0..w {
                let e = if shape == 2 && m == w - 1 {
                    radius + 1
                } else {
                    rng.below(radius as u64 + 1) as usize
                };
                for j in rng.subset(n, e.min(n)) {
                    cols[j][m] = (cols[j][m] + rng.range(1, Q as u64) as u16) % Q;
                    union.insert(j);
                }
            }
        }
        if union.len() > radius {
            split += 1;
        }
        let targets = [0u16, 3328];
        // model
        let req = Req::new("vec_decode")
            .list(&xs)
            .tok(d)
            .tok(w)
            .list(
                cols.iter()
                    .map(|c| format!("1 {}", Req::default().list(c).as_str().trim())),
            )
            .list(targets);
        let reply = r.call(req.as_str());
        let mut reply = Reply::new(&reply);
        let per_coord: Vec<Decoding> = reply.list(read_decoding);
        reply.end();
        assert_eq!(per_coord.len(), w);
        let want: Option<(Vec<u16>, Vec<usize>)> = per_coord
            .iter()
            .cloned()
            .collect::<Option<Vec<_>>>()
            .map(|rows| {
                let vals = rows.iter().flat_map(|(v, _)| v.clone()).collect();
                let bad: std::collections::BTreeSet<usize> =
                    rows.iter().flat_map(|(_, b)| b.clone()).collect();
                (vals, bad.into_iter().collect())
            });
        // code
        let fxs: Vec<F> = xs.iter().map(|&x| F(x)).collect();
        let fcols: Vec<Vec<F>> = cols
            .iter()
            .map(|c| c.iter().map(|&v| F(v)).collect())
            .collect();
        let refs: Vec<&[F]> = fcols.iter().map(|c| &c[..]).collect();
        let ftargets: Vec<F> = targets.iter().map(|&t| F(t)).collect();
        let got = decode_columns(&fxs, d + 1, &ftargets, &refs, &(case as u64).to_le_bytes()).map(
            |(vals, bad)| {
                (
                    vals.iter().map(|v| v.0).collect::<Vec<_>>(),
                    bad.into_iter().collect::<Vec<_>>(),
                )
            },
        );
        assert_eq!(
            got, want,
            "case {case}: xs = {xs:?}, d = {d}, cols = {cols:?}"
        );
        match want {
            Some(_) => decoded += 1,
            None => refused += 1,
        }
    }
    assert!(
        decoded > 80 && refused > 20 && split > 40,
        "{decoded} decoded, {refused} refused, {split} split"
    );
}

/// The joint decoder against the model of it (`decode_columns` of Release_Decoder.thy, whose
/// row decoder is the search and whose located set is an argument). The model's result must
/// not depend on the located set, and must be the code's: nothing located, the wrong columns
/// located, and an arbitrary set located.
#[test]
fn joint_decoder_agrees_with_its_model() {
    let Some(mut r) = Runner::start(&["decode_columns4"]) else {
        return;
    };
    let mut rng = Rng::new(0xdec0_0007);
    let (mut decoded, mut refused) = (0, 0);
    for case in 0..200 {
        let n = rng.range(1, 11) as usize;
        let k = rng.range(1, n as u64 + 2) as usize;
        let xs = points(&mut rng, n);
        let polys: Vec<Vec<u16>> = (0..4).map(|_| poly(&mut rng, k - 1)).collect();
        let mut cols: Vec<Vec<u16>> = xs
            .iter()
            .map(|&x| polys.iter().map(|p| eval(p, x)).collect())
            .collect();
        let radius = n.saturating_sub(k) / 2;
        let mut touched = std::collections::BTreeSet::new();
        for m in 0..4 {
            let e = rng.below(radius as u64 + 2) as usize;
            if case % 2 == 0 && m > 0 {
                continue;
            }
            for j in rng.subset(n, e.min(n)) {
                cols[j][m] = (cols[j][m] + rng.range(1, Q as u64) as u16) % Q;
                touched.insert(j);
            }
        }
        let fxs: Vec<F> = xs.iter().map(|&x| F(x)).collect();
        let fcols: Vec<Vec<F>> = cols
            .iter()
            .map(|c| c.iter().map(|&v| F(v)).collect())
            .collect();
        let refs: Vec<&[F]> = fcols.iter().map(|c| &c[..]).collect();
        let got = decode_columns(&fxs, k, &[F(0), F(7)], &refs, b"model").map(|(vals, bad)| {
            (
                vals.iter().map(|v| v.0).collect::<Vec<_>>(),
                bad.into_iter().collect::<Vec<_>>(),
            )
        });
        let arbitrary = rng.subset(n, rng.clone().below(n as u64 + 1) as usize);
        let touched: Vec<usize> = touched.into_iter().collect();
        for located in [&[][..], &touched[..], &arbitrary[..]] {
            let req = Req::new("decode_columns4")
                .list(located)
                .list(&xs)
                .tok(k)
                .lists(&cols)
                .list([0, 7]);
            let reply = r.call(req.as_str());
            let mut reply = Reply::new(&reply);
            let want = reply.opt(|r| {
                let vals: Vec<u16> = r
                    .list(|r| r.ints())
                    .into_iter()
                    .flatten()
                    .map(|v| v as u16)
                    .collect();
                let bad: Vec<usize> = r.ints().into_iter().map(|j| j as usize).collect();
                (vals, bad)
            });
            reply.end();
            assert_eq!(
                got, want,
                "case {case}: located = {located:?}, xs = {xs:?}, k = {k}, cols = {cols:?}"
            );
        }
        match got {
            Some(_) => decoded += 1,
            None => refused += 1,
        }
    }
    assert!(
        decoded > 60 && refused > 30,
        "{decoded} decoded, {refused} refused"
    );
}

/// The interpolation matrix against the Lagrange interpolation polynomial.
#[test]
fn interpolation_agrees() {
    let Some(mut r) = Runner::start(NEEDS) else {
        return;
    };
    let mut rng = Rng::new(0xdec0_0006);
    for case in 0..200 {
        let n = rng.range(1, 12) as usize;
        let xs = points(&mut rng, n);
        let ys: Vec<u16> = (0..n).map(|_| field(&mut rng)).collect();
        // targets: zero, a source point, and any element
        let targets = [0, xs[rng.below(n as u64) as usize], field(&mut rng)];
        let fxs: Vec<F> = xs.iter().map(|&x| F(x)).collect();
        let fys: Vec<F> = ys.iter().map(|&y| F(y)).collect();
        let ft: Vec<F> = targets.iter().map(|&t| F(t)).collect();
        let m = interpolate(&fxs, &ft);
        for (row, &t) in m.chunks_exact(n).zip(&targets) {
            let pts = xs.iter().zip(&ys).map(|(x, y)| format!("{x} {y}"));
            let want = r.ints(Req::new("lagrange").list(pts).tok(t).as_str())[0];
            assert_eq!(
                dot(row, &fys).0 as i128,
                want,
                "case {case}: xs = {xs:?}, ys = {ys:?}, t = {t}"
            );
        }
    }
}
