//! C1's agreement rule: `ShamirCtx::decode_interleaved` against `agreeing` and the premises
//! of `certified_is_honest` (C1_Quorum.thy), at the field of the profile.
//!
//! The model's rule is about a polynomial; the decoder returns its value at 0 and the rows on
//! it. The test rebuilds the polynomial of each column from the first f + 1 agreeing rows
//! (`interpolate_poly`) and asks the model whether that polynomial has degree at most f and
//! at least 2f + 1 agreements, and which rows agree with it.
//!
//! Rows here have at most three columns. The decoder compares rows on three random
//! combinations of the columns, which for up to three columns is the comparison of the rows
//! themselves except with probability about 1/q over the seed.
use pqtr_c1::params::C1Params;
use pqtr_c1::shamir::{DecodeError, ShamirCtx};
use pqtr_conformance::{Reply, Req, Rng, Runner};

const NEEDS: &[&str] = &["c1_agreeing", "c1_certified", "c1_poly"];
const Q: u64 = C1Params::P_R4096.q;

fn random_poly(rng: &mut Rng, degree: usize) -> Vec<u64> {
    (0..=degree).map(|_| rng.below(Q)).collect()
}

struct Board {
    /// The validator of each received row, in the order given to the decoder.
    who: Vec<usize>,
    rows: Vec<Vec<u64>>,
}

/// Rows of the honest polynomials for `who`, with the rows at `wrong` replaced.
fn board(
    ctx: &ShamirCtx,
    honest: &[Vec<u64>],
    who: Vec<usize>,
    wrong: &[usize],
    mut replace: impl FnMut(usize, usize) -> u64,
) -> Board {
    let rows = who
        .iter()
        .enumerate()
        .map(|(k, &i)| {
            (0..honest.len())
                .map(|col| {
                    if wrong.contains(&k) {
                        replace(k, col)
                    } else {
                        ctx.eval_poly(&honest[col], ctx.alphas[i])
                    }
                })
                .collect()
        })
        .collect();
    Board { who, rows }
}

fn column(b: &Board, col: usize) -> Vec<u64> {
    b.rows.iter().map(|r| r[col]).collect()
}

fn model_certified(
    r: &mut Runner,
    ctx: &ShamirCtx,
    f: usize,
    need: usize,
    cfs: &[u64],
    b: &Board,
    col: usize,
) -> bool {
    let req = Req::new("c1_certified")
        .tok(f)
        .tok(need)
        .list(&ctx.alphas)
        .list(cfs)
        .list(&b.who)
        .list(column(b, col));
    r.ints(req.as_str())[0] == 1
}

fn model_agreeing(
    r: &mut Runner,
    ctx: &ShamirCtx,
    cfs: &[u64],
    b: &Board,
    col: usize,
) -> Vec<usize> {
    let req = Req::new("c1_agreeing")
        .list(&ctx.alphas)
        .list(cfs)
        .list(&b.who)
        .list(column(b, col));
    let reply = r.call(req.as_str());
    let mut reply = Reply::new(&reply);
    let out = reply.ints().into_iter().map(|k| k as usize).collect();
    reply.end();
    out
}

/// Run the decoder and hold its answer against the model. Returns whether it decoded.
fn check(
    r: &mut Runner,
    ctx: &ShamirCtx,
    f: usize,
    honest: &[Vec<u64>],
    b: &Board,
    seed: u8,
    what: &str,
) -> bool {
    let need = 2 * f + 1;
    let rows: Vec<&[u64]> = b.rows.iter().map(|r| r.as_slice()).collect();
    match ctx.decode_interleaved(f, need, &b.who, &rows, &[seed; 32]) {
        Ok(dec) => {
            assert!(dec.agree.len() >= need, "{what}");
            let mut all: Vec<usize> = dec.agree.iter().chain(&dec.off).copied().collect();
            all.sort();
            assert_eq!(
                all,
                (0..b.who.len()).collect::<Vec<_>>(),
                "{what}: every row is agreeing or off"
            );
            let basis = &dec.agree[..f + 1];
            let xs: Vec<u64> = basis.iter().map(|&k| ctx.alphas[b.who[k]]).collect();
            let mut on_all: Vec<usize> = (0..b.who.len()).collect();
            for col in 0..honest.len() {
                let ys: Vec<u64> = basis.iter().map(|&k| b.rows[k][col]).collect();
                let cfs = ctx.interpolate_poly(&xs, &ys).expect("distinct points");
                assert!(
                    model_certified(r, ctx, f, need, &cfs, b, col),
                    "{what}: column {col} is certified"
                );
                let agreeing = model_agreeing(r, ctx, &cfs, b, col);
                on_all.retain(|k| agreeing.contains(k));
                let at0 = r.ints(Req::new("c1_poly").list(&cfs).tok(0).as_str())[0] as u64;
                assert_eq!(
                    dec.value_at_zero[col], at0,
                    "{what}: the value at 0, column {col}"
                );
            }
            let mut agree = dec.agree.clone();
            agree.sort();
            assert_eq!(agree, on_all, "{what}: the agreeing rows");
            true
        }
        Err(DecodeError::NotYetDecodable) => {
            // The honest polynomial at least is not certified.
            let certified =
                (0..honest.len()).all(|col| model_certified(r, ctx, f, need, &honest[col], b, col));
            assert!(
                !certified,
                "{what}: the honest polynomial has 2f + 1 agreements and was not decoded"
            );
            false
        }
        Err(e) => panic!("{what}: {e:?}"),
    }
}

#[test]
fn decoder_agrees_with_the_rule() {
    let Some(mut r) = Runner::start(NEEDS) else {
        return;
    };
    let mut rng = Rng::new(0xc1a9_0001);
    for (n, f) in [(4usize, 1usize), (7, 2), (10, 3), (13, 4)] {
        let ctx = ShamirCtx::new(Q, n);
        for cols in 1..=3 {
            let honest: Vec<Vec<u64>> = (0..cols).map(|_| random_poly(&mut rng, f)).collect();
            let order = |rng: &mut Rng, m: usize| rng.subset(n, m);
            // Everybody, nobody wrong.
            let b = board(&ctx, &honest, order(&mut rng, n), &[], |_, _| 0);
            assert!(check(&mut r, &ctx, f, &honest, &b, 1, "all honest"));
            // Everybody, exactly f wrong: decoded, and the f rows are off.
            let wrong: Vec<usize> = rng.subset(n, f);
            let mut junk = Rng::new(rng.next());
            let b = board(&ctx, &honest, order(&mut rng, n), &wrong, |_, _| {
                junk.below(Q)
            });
            assert!(check(&mut r, &ctx, f, &honest, &b, 2, "f wrong of n"));
            // Everybody, f + 1 wrong: 2f agree, one short.
            if n == 3 * f + 1 {
                let wrong: Vec<usize> = rng.subset(n, f + 1);
                let b = board(&ctx, &honest, order(&mut rng, n), &wrong, |_, _| {
                    junk.below(Q)
                });
                assert!(!check(&mut r, &ctx, f, &honest, &b, 3, "f + 1 wrong of n"));
            }
            // Exactly 2f + 1 received: all right decodes, one wrong does not.
            let b = board(&ctx, &honest, order(&mut rng, 2 * f + 1), &[], |_, _| 0);
            assert!(check(&mut r, &ctx, f, &honest, &b, 4, "2f + 1 received"));
            let b = board(&ctx, &honest, order(&mut rng, 2 * f + 1), &[f], |_, _| {
                junk.below(Q)
            });
            assert!(!check(
                &mut r,
                &ctx,
                f,
                &honest,
                &b,
                5,
                "2f + 1 received, one wrong"
            ));
            // 2f received: never enough.
            let b = board(&ctx, &honest, order(&mut rng, 2 * f), &[], |_, _| 0);
            assert!(!check(&mut r, &ctx, f, &honest, &b, 6, "2f received"));
            // The f wrong rows lie on a second polynomial of degree f that also passes
            // through f honest rows: it has 2f agreements, the honest one 2f + 1.
            let who = order(&mut rng, n);
            let wrong: Vec<usize> = (0..f).collect();
            let shared: Vec<usize> = (f..2 * f).collect();
            let second: Vec<Vec<u64>> = (0..cols)
                .map(|col| {
                    // honest + c * prod (x - alpha) over the shared rows
                    let mut v = vec![rng.below(Q - 1) + 1];
                    for &k in &shared {
                        let a = ctx.alphas[who[k]];
                        let mut next = vec![0u64; v.len() + 1];
                        for (i, &c) in v.iter().enumerate() {
                            next[i + 1] = ctx.m.add(next[i + 1], c);
                            next[i] = ctx.m.sub(next[i], ctx.m.mul(c, a));
                        }
                        v = next;
                    }
                    v.iter()
                        .zip(&honest[col])
                        .map(|(&x, &h)| ctx.m.add(x, h))
                        .collect()
                })
                .collect();
            let b = board(&ctx, &honest, who.clone(), &wrong, |k, col| {
                ctx.eval_poly(&second[col], ctx.alphas[who[k]])
            });
            assert!(check(
                &mut r,
                &ctx,
                f,
                &honest,
                &b,
                7,
                "f rows on a second polynomial"
            ));
            for col in 0..cols {
                assert!(
                    !model_certified(&mut r, &ctx, f, 2 * f + 1, &second[col], &b, col),
                    "the second polynomial is not certified"
                );
                assert_eq!(
                    model_agreeing(&mut r, &ctx, &second[col], &b, col).len(),
                    2 * f
                );
            }
        }
    }
}

/// Controls: with one more agreement demanded the honest polynomial of a board with f wrong
/// rows is no longer certified in the model while the decoder accepts it, and a polynomial
/// of degree f + 1 is refused whatever agrees with it.
#[test]
fn control_stricter_rule_disagrees() {
    let Some(mut r) = Runner::start(NEEDS) else {
        return;
    };
    let mut rng = Rng::new(0xc1a9_0002);
    let (n, f) = (7usize, 2usize);
    let ctx = ShamirCtx::new(Q, n);
    let honest = vec![random_poly(&mut rng, f)];
    let mut junk = Rng::new(7);
    let b = board(&ctx, &honest, (0..n).collect(), &[1, 4], |_, _| {
        junk.below(Q)
    });
    let rows: Vec<&[u64]> = b.rows.iter().map(|r| r.as_slice()).collect();
    let dec = ctx
        .decode_interleaved(f, 2 * f + 1, &b.who, &rows, &[9; 32])
        .expect("decodes");
    assert_eq!(dec.agree.len(), n - f);
    assert!(model_certified(&mut r, &ctx, f, n - f, &honest[0], &b, 0));
    assert!(!model_certified(
        &mut r,
        &ctx,
        f,
        n - f + 1,
        &honest[0],
        &b,
        0
    ));
    let high = vec![random_poly(&mut rng, f + 1)];
    let b = board(&ctx, &high, (0..n).collect(), &[], |_, _| 0);
    assert!(!model_certified(
        &mut r,
        &ctx,
        f,
        2 * f + 1,
        &high[0],
        &b,
        0
    ));
    assert_eq!(model_agreeing(&mut r, &ctx, &high[0], &b, 0).len(), n);
}
