//! Shamir sharing as Reed–Solomon coding. Party p holds the evaluation at
//! the point p + 1; the secret is the evaluation at 0. A word of dimension
//! k is the evaluations of a polynomial of degree below k.
use crate::field::*;

pub fn point<F: Gf>(p: usize) -> F::E {
    F::el(p + 1)
}

/// For each target, the coefficients that take the values at `nodes` of a
/// polynomial of degree below `nodes.len()` to its value there.
pub fn lagrange<F: Gf>(nodes: &[F::E], targets: &[F::E]) -> Vec<Vec<F::E>> {
    let scale: Vec<F::E> = nodes
        .iter()
        .map(|&a| {
            F::inv(
                nodes
                    .iter()
                    .filter(|&&b| b != a)
                    .fold(F::one(), |x, &b| F::mul(x, F::add(a, b))),
            )
        })
        .collect();
    targets
        .iter()
        .map(|&x| {
            if let Some(i) = nodes.iter().position(|&a| a == x) {
                let mut row = vec![F::E::default(); nodes.len()];
                row[i] = F::one();
                return row;
            }
            let all = nodes.iter().fold(F::one(), |y, &a| F::mul(y, F::add(x, a)));
            nodes
                .iter()
                .zip(&scale)
                .map(|(&a, &w)| F::mul(F::mul(all, w), F::inv(F::add(x, a))))
                .collect()
        })
        .collect()
}

/// Gao's decoder. The polynomial (coefficients, low first) of degree below
/// k that agrees with all but at most (m - k)/2 of the m points, if any.
pub fn gao<F: Gf>(xs: &[F::E], ys: &[F::E], k: usize) -> Option<Vec<F::E>> {
    let m = xs.len();
    assert_eq!(m, ys.len());
    if m < k {
        return None;
    }
    let zero = F::E::default();
    let trim = |mut p: Vec<F::E>| {
        while p.last() == Some(&zero) {
            p.pop();
        }
        p
    };
    // Newton interpolation; `g0` runs through the products of (X - x_i).
    let mut g0 = vec![F::one()];
    let mut g1 = vec![zero; m];
    let eval = |p: &[F::E], x: F::E| p.iter().rev().fold(zero, |v, &c| F::add(F::mul(v, x), c));
    for (&x, &y) in xs.iter().zip(ys) {
        let c = F::mul(F::add(y, eval(&g1, x)), F::inv(eval(&g0, x)));
        F::axpy(&mut g1[..g0.len()], c, &g0);
        let mut next = vec![zero];
        next.extend(&g0);
        F::axpy(&mut next[..g0.len()], x, &g0);
        g0 = next;
    }
    // Remainder sequence with the cofactor of g1.
    let (mut a, mut b) = (g0, trim(g1));
    let (mut u, mut v) = (vec![], vec![F::one()]);
    while 2 * b.len() > m + k {
        // deg b >= (m + k)/2: one division step.
        let lead = F::inv(*b.last().unwrap());
        let mut q = vec![zero; a.len().saturating_sub(b.len()) + 1];
        while a.len() >= b.len() {
            let s = a.len() - b.len();
            let c = F::mul(*a.last().unwrap(), lead);
            q[s] = c;
            F::axpy(&mut a[s..], c, &b);
            a = trim(a);
        }
        let mut w = vec![zero; (q.len() + v.len()).max(u.len())];
        w[..u.len()].copy_from_slice(&u);
        for (i, &c) in q.iter().enumerate() {
            F::axpy(&mut w[i..i + v.len()], c, &v);
        }
        std::mem::swap(&mut a, &mut b);
        u = std::mem::replace(&mut v, trim(w));
    }
    // b / v must be a polynomial of degree below k.
    let lead = F::inv(*v.last()?);
    let mut f = vec![zero; k];
    while b.len() >= v.len() {
        let s = b.len() - v.len();
        if s >= k {
            return None;
        }
        let c = F::mul(*b.last().unwrap(), lead);
        f[s] = c;
        F::axpy(&mut b[s..], c, &v);
        b = trim(b);
    }
    // At every point v(x) f(x) = v(x) y, so f misses y only at roots of v,
    // and deg v <= (m - k)/2: no count of the wrong posts is needed.
    b.is_empty().then_some(f)
}

/// What a batch of words decoded to.
pub struct Decoded<F: Gf> {
    /// One row per target point.
    pub values: Vec<Vec<F::E>>,
    /// Positions (indices into `rows`) with a symbol off the codeword.
    pub wrong: Vec<usize>,
}

/// Decode a batch of words of dimension k at once. `rows[i]` is party i's
/// row, one symbol per word, or None if nothing readable came. A result is
/// returned only if at least `agree` whole rows lie on it. With at most t
/// wrong parties and agree = k + t, at least k right rows fix every
/// polynomial, so a result is never wrong, whoever is late or silent; and
/// the right rows alone suffice once k + t of them are in, so nobody waits
/// for a timeout.
pub fn decode<F: Gf>(rows: &[Option<&[F::E]>], k: usize, agree: usize, targets: &[F::E]) -> Option<Decoded<F>> {
    assert!(agree >= k);
    let mut good: Vec<usize> = (0..rows.len()).filter(|&i| rows[i].is_some()).collect();
    let present = good.clone();
    let mut wrong = vec![];
    let len = rows.iter().flatten().next()?.len();
    assert!(rows.iter().flatten().all(|r| r.len() == len));
    'again: loop {
        if good.len() < agree {
            return None;
        }
        let (basis, rest) = good.split_at(k);
        let nodes: Vec<F::E> = basis.iter().map(|&i| point::<F>(i)).collect();
        let from: Vec<&[F::E]> = basis.iter().map(|&i| rows[i].unwrap()).collect();
        let at: Vec<F::E> = rest.iter().map(|&i| point::<F>(i)).collect();
        let w = lagrange::<F>(&nodes, &at);
        let mut expect = vec![vec![F::E::default(); len]; rest.len()];
        matmul::<F>(&mut expect, &|i, j| w[i][j], &from);
        for (e, &i) in expect.iter().zip(rest) {
            let Some(c) = e.iter().zip(rows[i].unwrap()).position(|(a, b)| a != b) else {
                continue;
            };
            // Word c is not a codeword on the rows still trusted: decode it
            // alone and drop the rows it convicts.
            let xs: Vec<F::E> = present.iter().map(|&i| point::<F>(i)).collect();
            let ys: Vec<F::E> = present.iter().map(|&i| rows[i].unwrap()[c]).collect();
            let f = gao::<F>(&xs, &ys, k)?;
            let bad: Vec<usize> = present
                .iter()
                .zip(xs.iter().zip(&ys))
                .filter(|&(i, (&x, &y))| {
                    good.contains(i) && f.iter().rev().fold(F::E::default(), |v, &c| F::add(F::mul(v, x), c)) != y
                })
                .map(|(&i, _)| i)
                .collect();
            if bad.is_empty() {
                return None;
            }
            good.retain(|i| !bad.contains(i));
            wrong.extend(bad);
            continue 'again;
        }
        let w = lagrange::<F>(&nodes, targets);
        let mut values = vec![vec![F::E::default(); len]; targets.len()];
        matmul::<F>(&mut values, &|i, j| w[i][j], &from);
        wrong.sort_unstable();
        return Some(Decoded { values, wrong });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn word<F: Gf>(f: &[F::E], n: usize) -> Vec<F::E> {
        (0..n)
            .map(|p| f.iter().rev().fold(F::E::default(), |v, &c| F::add(F::mul(v, point::<F>(p)), c)))
            .collect()
    }

    /// n = 4, t = 1 over GF(8), exhaustively: every line, every pattern of
    /// at most one wrong post and any set of late posts. The result is the
    /// right value or none, and it is there once 2t + 1 right posts are in.
    #[test]
    fn opening_is_right_or_waits_exhaustive() {
        type F = G3;
        let mut some = 0;
        for a in 0..64usize {
            let f = [F::el(a & 7), F::el(a >> 3)];
            let w = word::<F>(&f, 4);
            for present in 1u32..16 {
                for bad in 0..4 {
                    for delta in 0..8u8 {
                        let mut y = w.clone();
                        y[bad] ^= delta;
                        let rows: Vec<Option<&[u8]>> =
                            (0..4).map(|i| (present >> i & 1 == 1).then(|| &y[i..i + 1])).collect();
                        let right = (0..4).filter(|&i| present >> i & 1 == 1 && (i != bad || delta == 0)).count();
                        match decode::<F>(&rows, 2, 3, &[0]) {
                            Some(d) => {
                                assert_eq!(d.values[0][0], f[0]);
                                some += 1
                            }
                            None => assert!(right < 3),
                        }
                    }
                }
            }
        }
        assert!(some > 0);
    }

    fn spread<F: Gf>(n: usize, t: usize, len: usize) {
        let mut rng = 1u64;
        let mut next = || {
            rng = rng.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            F::el((rng >> 40) as usize & ((1 << F::W) - 1))
        };
        let polys: Vec<Vec<F::E>> = (0..len).map(|_| (0..=t).map(|_| next()).collect()).collect();
        let words: Vec<Vec<F::E>> = polys.iter().map(|f| word::<F>(f, n)).collect();
        let mut rows: Vec<Vec<F::E>> = (0..n).map(|p| words.iter().map(|w| w[p]).collect()).collect();
        // t parties are wrong, each in its own word only.
        for (i, p) in (0..t).map(|i| (i, (i * 3 + 2) % n)) {
            rows[p][i % len] = F::add(rows[p][i % len], F::one());
        }
        let view: Vec<Option<&[F::E]>> = rows.iter().map(|r| Some(&r[..])).collect();
        let d = decode::<F>(&view, t + 1, 2 * t + 1, &[F::E::default(), point::<F>(n)]).unwrap();
        for (c, f) in polys.iter().enumerate() {
            assert_eq!(d.values[0][c], f[0]);
        }
        let mut want: Vec<usize> = (0..t).map(|i| (i * 3 + 2) % n).collect();
        want.sort_unstable();
        assert_eq!(d.wrong, want);
        // One more wrong party in the same word: no 2t + 1 rows agree.
        let extra = (0..n).find(|p| !want.contains(p)).unwrap();
        let mut more = rows.clone();
        more[extra][0] = F::add(more[extra][0], F::one());
        let view: Vec<Option<&[F::E]>> = more.iter().map(|r| Some(&r[..])).collect();
        assert!(decode::<F>(&view, t + 1, 2 * t + 1, &[F::E::default()]).is_none());
        // The decoder alone: t wrong of n are corrected, t + 1 are refused.
        let xs: Vec<F::E> = (0..n).map(point::<F>).collect();
        let mut y = words[0].clone();
        for (i, y) in y.iter_mut().take(t).enumerate() {
            *y = F::add(*y, F::el(1 + i % 7));
        }
        assert_eq!(gao::<F>(&xs, &y, t + 1).as_ref(), Some(&polys[0]));
        y[t] = F::add(y[t], F::one());
        assert_eq!(gao::<F>(&xs, &y, t + 1), None);
    }

    #[test]
    fn batches_decode_with_t_wrong_rows() {
        spread::<G8>(7, 2, 5);
        spread::<G8>(100, 33, 40);
        spread::<G10>(301, 100, 20);
    }

    /// The boundary of the opening rule at n = 7, t = 2: with both corrupt
    /// posts in first, four honest posts are not enough and five are. A
    /// rule that decoded n - t = 5 posts of which two are wrong would have
    /// to guess: a second line of the same degree explains three of them.
    #[test]
    fn opening_waits_for_two_t_plus_one_agreeing_posts() {
        type F = G8;
        let f: Vec<u8> = vec![77, 5, 9];
        let w = word::<F>(&f, 7);
        // The corrupt pair lies on another polynomial that meets the true
        // one at the honest parties 2 and 3 (points 3 and 4).
        let lie = |p: usize| {
            let x = point::<F>(p);
            F::add(w[p], F::mul(F::add(x, 3), F::add(x, 4)))
        };
        let mut rows: Vec<Option<[u8; 1]>> = vec![None; 7];
        rows[0] = Some([lie(0)]);
        rows[1] = Some([lie(1)]);
        let run = |rows: &[Option<[u8; 1]>], agree| {
            let r: Vec<Option<&[u8]>> = rows.iter().map(|r| r.as_ref().map(|r| &r[..])).collect();
            decode::<F>(&r, 3, agree, &[0]).map(|d| (d.values[0][0], d.wrong))
        };
        for p in 2..7 {
            assert_eq!(run(&rows, 5), None, "{p}");
            // n - t posts are in once p = 5 has arrived; accepting on fewer
            // agreeing posts takes the lie before that.
            if p == 4 {
                assert_eq!(run(&rows, 4).map(|r| r.0), Some(lie_secret(&f)));
            }
            rows[p] = Some([w[p]]);
        }
        assert_eq!(run(&rows, 5), Some((77, vec![0, 1])));
    }
    /// The outer code of a batched opening at n = 3t + 1 and n = 3t + 2, at
    /// the boundary: t corrupt symbols on a second polynomial that meets the
    /// true one at as many honest points as it can. With one honest symbol
    /// late, n - t agreeing symbols are not there and nothing is accepted;
    /// when it comes, the right word is. At n = 3t + 2 a count of 2t + 1
    /// accepts the lie.
    #[test]
    fn outer_word_needs_n_minus_t_agreeing_symbols() {
        type F = G8;
        let t = 2;
        for n in [3 * t + 1, 3 * t + 2] {
            let k = n - 2 * t;
            let f: Vec<u8> = (0..k as u8).map(|i| 90 + 13 * i).collect();
            let w = word::<F>(&f, n);
            // The lie meets the truth at honest validators t, …, t + k - 2.
            let meets: Vec<u8> = (t..t + k - 1).map(point::<F>).collect();
            let lie = |x: u8| meets.iter().fold(1, |a, &m| F::mul(a, F::add(x, m)));
            let mut y = w.clone();
            for (p, y) in y.iter_mut().enumerate().take(t) {
                *y ^= lie(point::<F>(p));
            }
            let run = |late: bool, agree: usize| {
                let rows: Vec<Option<&[u8]>> = (0..n).map(|p| (!late || p + 1 < n).then(|| &y[p..p + 1])).collect();
                decode::<F>(&rows, k, agree, &[0]).map(|d| d.values[0][0])
            };
            assert_eq!(run(true, n - t), None);
            assert_eq!(run(false, n - t), Some(f[0]));
            // The lie has t + k - 1 = n - t - 1 symbols: 2t at n = 3t + 1,
            // and 2t + 1 one validator later.
            let only: Vec<Option<&[u8]>> = (0..n).map(|p| (p < t + k - 1).then(|| &y[p..p + 1])).collect();
            let got = decode::<F>(&only, k, n - t - 1, &[0]).map(|d| d.values[0][0]);
            assert_eq!(got, Some(f[0] ^ lie(0)));
            assert_eq!(decode::<F>(&only, k, n - t, &[0]).map(|d| d.values[0][0]), None);
            assert_eq!(n - t - 1 == 2 * t + 1, n == 3 * t + 2);
        }
    }
    fn lie_secret(f: &[u8]) -> u8 {
        f[0] ^ G8::mul(3, 4)
    }
}
