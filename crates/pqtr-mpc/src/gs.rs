//! Guruswami–Sudan list decoding of Reed–Solomon codes over GF(3329): Kötter's interpolation and
//! the Roth–Ruckenstein root finder.
//!
//! A packed stored sharing has degree `f + ell_s - 1 > f`, so `f` wrong votes are beyond the
//! unique decoding radius. They are within the list decoding radius for the stored widths that
//! [`crate::Params::with_widths`] admits, and `KeyValid` picks the right element of the list.
//!
//! The algorithm follows the decoder of the second Carbon lane's uncompiled rewrite, which the
//! Carbon-mining lane ported to Python and ran (`docs/carbon-mining.md` §1 A4); the multiplicity
//! is chosen by exact monomial count.
use crate::field::{F, Q};

/// The smallest multiplicity `s <= cap` for which an interpolation polynomial exists that vanishes
/// `s` times at each of `n` points and whose roots include every polynomial of degree `<= d`
/// agreeing with `min_agree` points. Returns `(s, weighted degree bound, y-degree bound)`.
pub fn gs_params(n: usize, d: usize, min_agree: usize, cap: usize) -> Option<(usize, usize, usize)> {
    if d == 0 {
        return None;
    }
    for s in 1..=cap {
        let c_max = min_agree * s - 1;
        let l_max = c_max / d;
        let monomials: usize = (0..=l_max).map(|j| c_max - j * d + 1).sum();
        if monomials > n * s * (s + 1) / 2 {
            return Some((s, c_max, l_max));
        }
    }
    None
}

/// The smallest agreement in `floor ..= n` that [`gs_params`] can decode at a multiplicity of at
/// most `s` (`None` if not even agreement `n` can). For a fixed bound on the multiplicity, what is
/// decodable grows with the agreement, so this is a binary search.
pub fn smallest_agreement(n: usize, d: usize, floor: usize, s: usize) -> Option<usize> {
    if floor > n || gs_params(n, d, n, s).is_none() {
        return None;
    }
    let (mut lo, mut hi) = (floor, n);
    while lo < hi {
        let mid = (lo + hi) / 2;
        if gs_params(n, d, mid, s).is_some() { hi = mid } else { lo = mid + 1 }
    }
    Some(lo)
}

fn horner(coeffs_low_first: &[F], x: F) -> F {
    coeffs_low_first.iter().rev().fold(F(0), |acc, &c| acc * x + c)
}

/// All polynomials of degree `<= d` that agree with `ys` on at least `min_agree` of the points
/// `xs`, as their evaluations at `xs`. Empty if no multiplicity up to `cap` suffices.
pub fn list_decode(xs: &[F], d: usize, min_agree: usize, ys: &[F], cap: usize) -> Vec<Vec<F>> {
    let n = xs.len();
    if n == 0 || min_agree <= d || min_agree > n {
        return Vec::new();
    }
    let Some((s, c_max, l_max)) = gs_params(n, d, min_agree, cap) else { return Vec::new() };
    // binom[a][r] = C(a, r) mod q for r < s.
    let mut binom = vec![vec![F(0); s]; c_max + 1];
    for a in 0..=c_max {
        binom[a][0] = F(1);
        for r in 1..s.min(a + 1) {
            binom[a][r] = binom[a - 1][r - 1] + binom[a - 1][r];
        }
    }
    // polys[k][b][a]: coefficient of x^a y^b of the k-th basis polynomial; it starts as y^k.
    let mut polys: Vec<Vec<Vec<F>>> = (0..=l_max)
        .map(|k| {
            let mut q: Vec<Vec<F>> = (0..=l_max).map(|j| vec![F(0); c_max - j * d + 1]).collect();
            q[k][0] = F(1);
            q
        })
        .collect();
    let mut wdeg: Vec<usize> = (0..=l_max).map(|k| k * d).collect();
    let mut xp = vec![F(1); c_max + 1];
    let mut yp = vec![F(1); l_max + 1];
    let mut deltas = vec![F(0); l_max + 1];
    for (&xi, &yi) in xs.iter().zip(ys) {
        for a in 1..=c_max {
            xp[a] = xp[a - 1] * xi;
        }
        for b in 1..=l_max {
            yp[b] = yp[b - 1] * yi;
        }
        for rx in 0..s {
            for ry in 0..s - rx {
                // The (rx, ry) Hasse derivative of every basis polynomial at (xi, yi).
                let mut best: Option<usize> = None;
                for k in 0..=l_max {
                    deltas[k] = F(0);
                    if wdeg[k] > c_max {
                        continue;
                    }
                    let mut sy = F(0);
                    for b in ry..=l_max {
                        let qb = &polys[k][b];
                        let max_a = if wdeg[k] < b * d { 0 } else { (wdeg[k] - b * d).min(qb.len() - 1) };
                        if max_a < rx {
                            continue;
                        }
                        let mut sx = 0u64;
                        for a in rx..=max_a {
                            sx += (qb[a] * binom[a][rx]).0 as u64 * xp[a - rx].0 as u64;
                        }
                        sy = sy + F::reduce_u64(sx) * binom[b][ry] * yp[b - ry];
                    }
                    deltas[k] = sy;
                    if sy != F(0) && best.is_none_or(|bst| (wdeg[k], k) < (wdeg[bst], bst)) {
                        best = Some(k);
                    }
                }
                let Some(best) = best else { continue };
                let inv = deltas[best].inv();
                let star = polys[best].clone();
                let sw = wdeg[best];
                for k in 0..=l_max {
                    if k != best && deltas[k] != F(0) && wdeg[k] <= c_max {
                        let sc = deltas[k] * inv;
                        for b in 0..=l_max {
                            let max_a = sw.saturating_sub(b * d).min(star[b].len() - 1);
                            for a in 0..=max_a {
                                polys[k][b][a] = polys[k][b][a] - star[b][a] * sc;
                            }
                        }
                    }
                }
                wdeg[best] += 1;
                if wdeg[best] <= c_max {
                    // Multiply by (x - xi).
                    for row in polys[best].iter_mut() {
                        let mut prev = F(0);
                        for c in row.iter_mut() {
                            let cur = *c;
                            *c = prev - cur * xi;
                            prev = cur;
                        }
                    }
                }
            }
        }
    }
    let Some(kb) = (0..=l_max).filter(|&k| wdeg[k] <= c_max).min_by_key(|&k| (wdeg[k], k)) else { return Vec::new() };
    let mut found = Vec::new();
    let mut coeffs = vec![F(0); d + 1];
    y_roots(&polys[kb], d, 0, &mut coeffs, &mut found);
    let mut valid: Vec<Vec<F>> = Vec::new();
    for fc in found {
        let ev: Vec<F> = xs.iter().map(|&x| horner(&fc, x)).collect();
        if ev.iter().zip(ys).filter(|(a, b)| a == b).count() >= min_agree && !valid.contains(&ev) {
            valid.push(ev);
        }
    }
    valid
}

/// Roth–Ruckenstein: every `f(x)` of degree `<= d` with `Q(x, f(x)) = 0`, coefficient by coefficient.
fn y_roots(q: &[Vec<F>], d: usize, level: usize, coeffs: &mut Vec<F>, out: &mut Vec<Vec<F>>) {
    let l_max = q.len() - 1;
    let Some(mv) = q.iter().filter_map(|row| row.iter().position(|&c| c != F(0))).min() else {
        coeffs[level..].iter_mut().for_each(|c| *c = F(0));
        out.push(coeffs.clone());
        return;
    };
    // Q(x, y) = x^mv (g(y) + x (...)): the next coefficient is a root of g.
    let g: Vec<F> = q.iter().map(|row| row.get(mv).copied().unwrap_or(F(0))).collect();
    let mut roots = Vec::new();
    if g.iter().skip(2).all(|&c| c == F(0)) {
        if g.len() > 1 && g[1] != F(0) {
            roots.push((F(0) - g[0]) * g[1].inv());
        } else if g[0] == F(0) {
            roots.push(F(0));
        }
    } else {
        roots.extend((0..Q).map(F).filter(|&r| horner(&g, r) == F(0)));
    }
    for root in roots {
        coeffs[level] = root;
        if level == d {
            out.push(coeffs.clone());
            continue;
        }
        // Q'(x, y) = Q(x, x y + root) / x^mv.
        let max_len = q.iter().map(|row| row.len().saturating_sub(mv)).max().unwrap_or(0);
        let mut next: Vec<Vec<F>> = (0..=l_max).map(|j| vec![F(0); max_len + j]).collect();
        let mut col = vec![F(0); l_max + 1];
        for a_rel in 0..max_len {
            let a = mv + a_rel;
            for (c, row) in col.iter_mut().zip(q) {
                *c = row.get(a).copied().unwrap_or(F(0));
            }
            if root != F(0) {
                for k in 0..=l_max {
                    for j in (k + 1..=l_max).rev() {
                        col[j - 1] = col[j - 1] + root * col[j];
                    }
                }
            }
            for j in 0..=l_max {
                next[j][a_rel + j] = col[j];
            }
        }
        y_roots(&next, d, level + 1, coeffs, out);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sharing::{parties, random};

    /// The multiplicities of the Carbon-mining lane's table (`docs/carbon-mining-checks/t_params.out`),
    /// for `f` wrong votes among all `n`.
    #[test]
    fn exact_multiplicities() {
        let s = |n: usize, w: usize| {
            let f = (n - 1) / 3;
            gs_params(n, f + w - 1, n - f, 400).map(|p| p.0)
        };
        assert_eq!([s(100, 8), s(100, 10), s(100, 12), s(100, 16)], [Some(3), Some(5), Some(17), None]);
        assert_eq!([s(2000, 128), s(2000, 160), s(2000, 192), s(2000, 223)], [Some(3), Some(4), Some(9), Some(167)]);
    }

    /// `smallest_agreement` is the least agreement `gs_params` accepts, at every bound on the
    /// multiplicity; it falls as the bound rises and stays above `sqrt(n d)`.
    #[test]
    fn smallest_agreement_is_the_threshold_of_gs_params() {
        for (n, d) in [(94usize, 40usize), (100, 40), (16, 6), (2000, 793)] {
            let mut last = n + 1;
            for s in 1..=24 {
                let Some(a) = smallest_agreement(n, d, d + 1, s) else { continue };
                assert!(gs_params(n, d, a, s).is_some() && (a == d + 1 || gs_params(n, d, a - 1, s).is_none()), "n = {n}, s = {s}");
                assert!(a <= last && a * a > n * d);
                last = a;
            }
            assert!(last <= n, "n = {n}: nothing decodable");
        }
        // The case of the audit's P0: 94 votes, degree 40, 67 agree. Multiplicity 2 reaches them.
        assert_eq!([smallest_agreement(94, 40, 61, 1), smallest_agreement(94, 40, 61, 2)], [Some(68), Some(66)]);
        assert_eq!(gs_params(94, 40, 61, 400), None);
    }

    /// `f` wrong votes of every structure are beyond the unique radius and inside the list radius.
    #[test]
    fn decodes_f_errors_beyond_the_unique_radius() {
        for (n, w) in [(16usize, 2usize), (31, 4), (40, 4)] {
            let f = (n - 1) / 3;
            let d = f + w - 1;
            assert!(f > (n - d - 1) / 2, "the case must be beyond unique decoding");
            let xs = parties(n);
            for trial in 0..4 {
                let poly = random(d + 1);
                let truth: Vec<F> = xs.iter().map(|&x| horner(&poly, x)).collect();
                let mut ys = truth.clone();
                // Errors: random, or (odd trials) all on one other polynomial of degree d.
                let other = random(d + 1);
                for (i, y) in ys.iter_mut().enumerate().skip(trial).take(f) {
                    *y = if trial % 2 == 0 { *y + F(1 + (i as u16 * 7) % 100) } else { horner(&other, xs[i]) };
                }
                let list = list_decode(&xs, d, n - f, &ys, 20);
                assert!(list.contains(&truth), "n = {n}, w = {w}, trial {trial}: {} candidates, none the truth", list.len());
                assert!(list.len() <= 2);
            }
        }
    }
}
