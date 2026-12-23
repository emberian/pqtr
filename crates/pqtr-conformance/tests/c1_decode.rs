//! C1's certificate decoder as coded: `ShamirCtx::decode_interleaved` against `decode_comb` of
//! C1_Decoder.thy (export `c1`, `conf_decode_comb`), at the field of the profile P-R4096.
//!
//! Both sides get the same combination coefficients: the code derives them from the seed
//! (`combination_coeffs`), and the test hands the model the same lists. The boards have rows of
//! 1 to 12 columns from a subset of the validators in any order, with wrong rows up to past
//! the decoding radius and, from four columns on, rows whose error is in the kernel of the
//! combinations. The result must be the same: the value at 0, the agreeing positions and the
//! others, or a refusal on both sides.
//!
//! `differs_exact_agreement_and_combinations` pins difference D4: on a row whose error is in
//! the kernel, the decoder (and `decode_comb`) count the row as agreeing, and `agreeing` of
//! C1_Quorum.thy does not.
use pqtr_c1::params::C1Params;
use pqtr_c1::shamir::{COMBINATIONS, ShamirCtx};
use pqtr_conformance::{Reply, Req, Rng, Runner};

const NEEDS: &[&str] = &["c1_decode_comb", "c1_agreeing"];
const Q: u64 = C1Params::P_R4096.q;

struct Board {
    who: Vec<usize>,
    rows: Vec<Vec<u64>>,
}

/// The model's answer: the value at 0, the agreeing and the other positions.
type Answer = Option<(Vec<u64>, Vec<usize>, Vec<usize>)>;

fn model(
    r: &mut Runner,
    ctx: &ShamirCtx,
    f: usize,
    need: usize,
    b: &Board,
    seed: &[u8; 32],
) -> Answer {
    let cols = b.rows[0].len();
    let coeffs = ctx.combination_coeffs(seed, cols);
    let cs: Vec<&[u64]> = coeffs.chunks(cols).collect();
    assert_eq!(cs.len(), COMBINATIONS);
    let req = Req::new("c1_decode_comb")
        .tok(f)
        .tok(need)
        .list(&ctx.alphas)
        .list(&b.who)
        .lists(cs)
        .lists(&b.rows);
    let reply = r.call(req.as_str());
    let mut rd = Reply::new(&reply);
    let out = rd.opt(|rd| {
        let v = rd.ints().into_iter().map(|x| x as u64).collect();
        let ag = rd.ints().into_iter().map(|x| x as usize).collect();
        let off = rd.ints().into_iter().map(|x| x as usize).collect();
        (v, ag, off)
    });
    rd.end();
    out
}

fn code(ctx: &ShamirCtx, f: usize, need: usize, b: &Board, seed: &[u8; 32]) -> Answer {
    let rows: Vec<&[u64]> = b.rows.iter().map(|r| r.as_slice()).collect();
    ctx.decode_interleaved(f, need, &b.who, &rows, seed)
        .ok()
        .map(|d| (d.value_at_zero, d.agree, d.off))
}

/// An error vector e with sum_c coeffs[j * cols + c] * e[c] = 0 for every combination j:
/// the last cols - 3 entries random, the first three solved for (Cramer's rule).
fn kernel_error(ctx: &ShamirCtx, rng: &mut Rng, coeffs: &[u64], cols: usize) -> Option<Vec<u64>> {
    let m = &ctx.m;
    let mut e = vec![0u64; cols];
    for x in e.iter_mut().skip(3) {
        *x = rng.below(Q);
    }
    if e[3..].iter().all(|&x| x == 0) {
        e[3] = 1;
    }
    // A x = b with A[j][c] = coeffs[j * cols + c] (c < 3), b[j] = -sum_{c >= 3} coeffs * e
    let a = |j: usize, c: usize| coeffs[j * cols + c];
    let bvec: Vec<u64> = (0..3)
        .map(|j| {
            let s = (3..cols).fold(0, |acc, c| m.add(acc, m.mul(a(j, c), e[c])));
            m.sub(0, s)
        })
        .collect();
    let det3 = |col: &dyn Fn(usize, usize) -> u64| {
        let t1 = m.mul(
            col(0, 0),
            m.sub(m.mul(col(1, 1), col(2, 2)), m.mul(col(1, 2), col(2, 1))),
        );
        let t2 = m.mul(
            col(0, 1),
            m.sub(m.mul(col(1, 0), col(2, 2)), m.mul(col(1, 2), col(2, 0))),
        );
        let t3 = m.mul(
            col(0, 2),
            m.sub(m.mul(col(1, 0), col(2, 1)), m.mul(col(1, 1), col(2, 0))),
        );
        m.add(m.sub(t1, t2), t3)
    };
    let d = det3(&|j, c| a(j, c));
    if d == 0 {
        return None;
    }
    let dinv = m.inv(d)?;
    for k in 0..3 {
        let dk = det3(&|j, c| if c == k { bvec[j] } else { a(j, c) });
        e[k] = m.mul(dk, dinv);
    }
    Some(e)
}

/// A board of the honest rows for `who`, some replaced: `wrong` arbitrary, `kernel` moved by an
/// error in the kernel of the combinations of `seed`.
fn board(
    ctx: &ShamirCtx,
    rng: &mut Rng,
    honest: &[Vec<u64>],
    who: Vec<usize>,
    wrong: &[usize],
    kernel: &[usize],
    seed: &[u8; 32],
) -> Board {
    let cols = honest.len();
    let coeffs = ctx.combination_coeffs(seed, cols);
    let rows = who
        .iter()
        .enumerate()
        .map(|(k, &i)| {
            let row: Vec<u64> = (0..cols)
                .map(|c| ctx.eval_poly(&honest[c], ctx.alphas[i]))
                .collect();
            if wrong.contains(&k) {
                (0..cols).map(|_| rng.below(Q)).collect()
            } else if kernel.contains(&k) {
                let e = kernel_error(ctx, rng, &coeffs, cols).expect("an invertible system");
                row.iter().zip(&e).map(|(&v, &x)| ctx.m.add(v, x)).collect()
            } else {
                row
            }
        })
        .collect();
    Board { who, rows }
}

#[test]
fn decoder_is_decode_comb() {
    let Some(mut r) = Runner::start(NEEDS) else {
        return;
    };
    let mut rng = Rng::new(41);
    let (mut decoded, mut refused, mut kernels) = (0, 0, 0);
    for case in 0..400 {
        let n = *rng.pick(&[4usize, 7, 10, 13]);
        let f = (n - 1) / 3;
        let ctx = ShamirCtx::new(Q, n);
        let cols = *rng.pick(&[1usize, 2, 3, 4, 5, 12]);
        let honest: Vec<Vec<u64>> = (0..cols)
            .map(|_| (0..=f).map(|_| rng.below(Q)).collect())
            .collect();
        let size = rng.range((2 * f) as u64, n as u64 + 1) as usize;
        let mut who: Vec<usize> = rng.subset(n, size);
        if rng.coin() {
            who.sort();
        }
        let errors = rng.below((f + 2) as u64) as usize;
        let picked = rng.subset(size, errors.min(size));
        let (kernel, wrong): (Vec<usize>, Vec<usize>) = if cols >= 4 {
            let k = rng.below(picked.len() as u64 + 1) as usize;
            (picked[..k].to_vec(), picked[k..].to_vec())
        } else {
            (vec![], picked)
        };
        let mut seed = [0u8; 32];
        seed[..8].copy_from_slice(&rng.next().to_le_bytes());
        let b = board(&ctx, &mut rng, &honest, who, &wrong, &kernel, &seed);
        let need = 2 * f + 1;
        let c = code(&ctx, f, need, &b, &seed);
        let m = model(&mut r, &ctx, f, need, &b, &seed);
        assert_eq!(
            c, m,
            "case {case}: n {n}, f {f}, {cols} columns, rows of {:?}, wrong {wrong:?}, kernel {kernel:?}",
            b.who
        );
        if c.is_some() {
            decoded += 1
        } else {
            refused += 1
        }
        kernels += kernel.len();
    }
    eprintln!("decoded {decoded}, refused {refused}, rows with an error in the kernel {kernels}");
    assert!(decoded > 100 && refused > 20 && kernels > 50);
}

/// Difference D4: a row whose error is in the kernel of the combinations agrees for the
/// decoder and for `decode_comb`, and not for `agreeing` of C1_Quorum.thy.
#[test]
fn differs_exact_agreement_and_combinations() {
    let Some(mut r) = Runner::start(NEEDS) else {
        return;
    };
    let mut rng = Rng::new(42);
    let (n, f, cols) = (7, 2, 6);
    let ctx = ShamirCtx::new(Q, n);
    let honest: Vec<Vec<u64>> = (0..cols)
        .map(|_| (0..=f).map(|_| rng.below(Q)).collect())
        .collect();
    let seed = [7u8; 32];
    let b = board(&ctx, &mut rng, &honest, (0..n).collect(), &[], &[2], &seed);
    let c = code(&ctx, f, 2 * f + 1, &b, &seed).expect("decodes");
    assert_eq!(c, model(&mut r, &ctx, f, 2 * f + 1, &b, &seed).unwrap());
    assert!(c.1.contains(&2), "the decoder counts row 2 as agreeing");
    let differs = (0..cols).any(|col| {
        let req = Req::new("c1_agreeing")
            .list(&ctx.alphas)
            .list(&honest[col])
            .list(&b.who)
            .list(b.rows.iter().map(|row| row[col]));
        let reply = r.call(req.as_str());
        let mut rd = Reply::new(&reply);
        let ag = rd.ints();
        rd.end();
        !ag.contains(&2)
    });
    assert!(
        differs,
        "C1_Quorum's agreeing excludes row 2 in some column"
    );
}
