//! Shamir sharing helpers over GF(3329): interpolation, Vandermonde extraction, and Reed–Solomon
//! error location and decoding (Berlekamp–Massey) over GF(3329) and GF(3329^13).
use crate::{
    ext::{EXT_DEG, Ext},
    field::{Buffer, F, Q, zeros},
};
use std::collections::BTreeSet;
use zeroize::Zeroizing;

/// Slot points of a packed sharing of width `w`: `0, q - 1, q - 2, ...`. They differ from the
/// member points `1 ..= n` while `n + w <= q`. A sharing of width 1 keeps its secret at 0.
pub fn slot_points(w: usize) -> Vec<F> {
    (0..w).map(|u| F(0) - F(u as u16)).collect()
}

pub fn parties(n: usize) -> Vec<F> {
    (1..=n).map(|i| F(i as u16)).collect()
}
// Barycentric denominators. All points and dimensions are public.
pub fn weights(xs: &[F]) -> Vec<F> {
    xs.iter()
        .map(|&x| {
            xs.iter()
                .filter(|&&y| y != x)
                .fold(F(1), |a, &y| a * (x - y))
                .inv()
        })
        .collect()
}
pub fn interpolate(xs: &[F], ys: &[F]) -> Vec<F> {
    let inv = weights(xs);
    let mut out = vec![F(0); xs.len() * ys.len()];
    for (&y, row) in ys.iter().zip(out.chunks_mut(xs.len())) {
        // Prefix/suffix products also work when y is a source point.
        let mut p = F(1);
        for (v, &x) in row.iter_mut().zip(xs) {
            *v = p;
            p = p * (y - x);
        }
        p = F(1);
        for j in (0..xs.len()).rev() {
            row[j] = row[j] * p * inv[j];
            p = p * (y - xs[j]);
        }
    }
    out
}
/// Shamir shares of `secret` at `points`: evaluations of `secret + r_1 X + ... + r_d X^d` for the
/// randomizer `r`. Any `d` shares are a bijective image of the randomizer, for every secret.
pub fn shamir_shares(secret: F, randomizer: &[F], points: &[F]) -> Vec<F> {
    points
        .iter()
        .map(|&x| randomizer.iter().rev().fold(F(0), |acc, &c| acc * x + c) * x + secret)
        .collect()
}
pub fn dot(a: &[F], b: &[F]) -> F {
    debug_assert_eq!(a.len(), b.len());
    let sum: u64 = a.iter().zip(b).map(|(x, y)| x.0 as u64 * y.0 as u64).sum();
    F::reduce_u64(sum)
}

/// Dot product of base-field public weights `a` against extension-field shares `b`.
pub fn dot_base_ext(a: &[F], b: &[Ext]) -> Ext {
    debug_assert_eq!(a.len(), b.len());
    let mut sums = [0u64; EXT_DEG];
    for (&F(w), x) in a.iter().zip(b) {
        let w64 = w as u64;
        for (dst, &limb) in sums.iter_mut().zip(&x.0) {
            *dst += w64 * (limb.0 as u64);
        }
    }
    let mut out = [F(0); EXT_DEG];
    for (dst, &s) in out.iter_mut().zip(&sums) {
        *dst = F::reduce_u64(s);
    }
    Ext(out)
}

// Fresh independent OS coins for every dealer. Only the rejection flag
// affects timing. It is independent of the retained uniform field element.
pub fn random(len: usize) -> Buffer {
    let mut out = zeros(len);
    let mut buf = Zeroizing::new(vec![0u8; (len + 16).min(32768) * 2]);
    let mut pos = 0;
    while pos < len {
        getrandom::fill(&mut buf).expect("OS randomness unavailable");
        for b in buf.chunks_exact(2) {
            let v = u16::from_le_bytes([b[0], b[1]]);
            if v < 19 * Q {
                out[pos] = F::reduce_u32(v as u32);
                pos += 1;
                if pos == len {
                    break;
                }
            }
        }
    }
    out
}

/// Vandermonde randomness-extraction matrix M[i, j] = alpha_j^i of size `k x m`
/// (`k <= m <= 3328`). Every `k x k` minor is nonsingular over GF(3329).
pub fn vandermonde_extractor(k: usize, m: usize) -> Vec<F> {
    assert!(k <= m && m < Q as usize);
    let pts = parties(m);
    let mut mat = vec![F(1); k * m];
    for i in 1..k {
        let prev_off = (i - 1) * m;
        let cur_off = i * m;
        for j in 0..m {
            mat[cur_off + j] = mat[prev_off + j] * pts[j];
        }
    }
    mat
}

/// Berlekamp-Massey over GF(3329): return monic error-locator polynomial (highest degree first)
/// whose roots are the corrupted evaluation points `xs[i]`.
pub fn berlekamp_massey_f(s: &[F]) -> Vec<F> {
    let mut c = vec![F(0); s.len() + 1];
    c[0] = F(1);
    let mut old = c.clone();
    let (mut len, mut shift, mut last) = (0usize, 1usize, F(1));
    for i in 0..s.len() {
        let discrepancy = (0..=len).fold(F(0), |v, j| v + c[j] * s[i - j]);
        if discrepancy == F(0) {
            shift += 1;
            continue;
        }
        let before = c.clone();
        let scale = discrepancy * last.inv();
        for j in shift..c.len() {
            c[j] = c[j] - scale * old[j - shift];
        }
        if 2 * len <= i {
            old = before;
            last = discrepancy;
            len = i + 1 - len;
            shift = 1;
        } else {
            shift += 1;
        }
    }
    c.truncate(len + 1);
    c
}

/// Berlekamp-Massey over GF(3329^13) for joint multi-block error location.
pub fn berlekamp_massey_ext(s: &[Ext]) -> Vec<Ext> {
    let mut c = vec![Ext::ZERO; s.len() + 1];
    c[0] = Ext::ONE;
    let mut old = c.clone();
    let (mut len, mut shift, mut last) = (0usize, 1usize, Ext::ONE);
    for i in 0..s.len() {
        let mut discrepancy = Ext::ZERO;
        for j in 0..=len {
            discrepancy = discrepancy + c[j] * s[i - j];
        }
        if discrepancy.is_zero() {
            shift += 1;
            continue;
        }
        let before = c.clone();
        let scale = discrepancy * last.inv();
        for j in shift..c.len() {
            c[j] = c[j] - scale * old[j - shift];
        }
        if 2 * len <= i {
            old = before;
            last = discrepancy;
            len = i + 1 - len;
            shift = 1;
        } else {
            shift += 1;
        }
    }
    c.truncate(len + 1);
    c
}

/// Dual Reed-Solomon parity-check matrix of size `(xs.len() - k) x xs.len()`
/// for codewords of degree `< k` evaluated at `xs`.
pub fn rs_parity_checks(xs: &[F], k: usize) -> Vec<F> {
    assert!(xs.len() >= k);
    let mut checks = Vec::with_capacity((xs.len() - k) * xs.len());
    let mut row = weights(xs);
    for _ in k..xs.len() {
        checks.extend_from_slice(&row);
        for (v, &x) in row.iter_mut().zip(xs) {
            *v = *v * x;
        }
    }
    checks
}

/// Locate up to `floor((xs.len() - k) / 2)` corrupted indices in an `Ext`-combined codeword
/// evaluated at base-field points `xs`, returning the sorted indices into `xs` that are bad.
pub fn rs_locate_errors_ext(xs: &[F], k: usize, combined_row: &[Ext]) -> Option<Vec<usize>> {
    if xs.len() < k || combined_row.len() != xs.len() {
        return None;
    }
    let n = xs.len();
    let checks = rs_parity_checks(xs, k);
    let synd: Vec<Ext> = checks
        .chunks_exact(n)
        .map(|c| dot_base_ext(c, combined_row))
        .collect();
    if synd.iter().all(Ext::is_zero) {
        return Some(Vec::new());
    }
    let radius = synd.len() / 2;
    let loc = berlekamp_massey_ext(&synd);
    if loc.len() > radius + 1 {
        return None;
    }
    let mut bad = Vec::new();
    let mut good_xs = Vec::with_capacity(n);
    let mut good_ys = Vec::with_capacity(n);
    for (i, (&x, &y)) in xs.iter().zip(combined_row).enumerate() {
        let eval = loc
            .iter()
            .fold(Ext::ZERO, |acc, &coef| acc.scale(x) + coef);
        if eval.is_zero() {
            bad.push(i);
        } else {
            good_xs.push(x);
            good_ys.push(y);
        }
    }
    if bad.len() != loc.len() - 1 || bad.len() > radius || good_xs.len() < k {
        return None;
    }
    if good_xs.len() > k {
        let verify = interpolate(&good_xs[..k], &good_xs[k..]);
        for (c, &want) in verify.chunks_exact(k).zip(&good_ys[k..]) {
            if dot_base_ext(c, &good_ys[..k]) != want {
                return None;
            }
        }
    }
    Some(bad)
}

/// Robustly decode a single base-field row of degree `< k` evaluated at `xs`,
/// returning `(slot_values_at_targets, bad_indices_in_xs)`.
pub fn rs_decode_row_f(xs: &[F], k: usize, targets: &[F], row: &[F]) -> Option<(Vec<F>, Vec<usize>)> {
    if xs.len() < k || row.len() != xs.len() {
        return None;
    }
    let n = xs.len();
    let checks = rs_parity_checks(xs, k);
    let synd: Vec<F> = checks.chunks_exact(n).map(|c| dot(c, row)).collect();
    if synd.iter().all(|&s| s == F(0)) {
        let interp = interpolate(&xs[..k], targets);
        let vals = interp.chunks_exact(k).map(|c| dot(c, &row[..k])).collect();
        return Some((vals, Vec::new()));
    }
    let radius = synd.len() / 2;
    let loc = berlekamp_massey_f(&synd);
    if loc.len() > radius + 1 {
        return None;
    }
    let mut bad = Vec::new();
    let mut good_xs = Vec::with_capacity(n);
    let mut good_ys = Vec::with_capacity(n);
    for (i, (&x, &y)) in xs.iter().zip(row).enumerate() {
        if loc.iter().fold(F(0), |v, &a| v * x + a) == F(0) {
            bad.push(i);
        } else {
            good_xs.push(x);
            good_ys.push(y);
        }
    }
    if bad.len() != loc.len() - 1 || bad.len() > radius || good_xs.len() < k {
        return None;
    }
    let mut dst = targets.to_vec();
    dst.extend_from_slice(&good_xs[k..]);
    let m = interpolate(&good_xs[..k], &dst);
    let mut out = Vec::with_capacity(targets.len());
    for (i, c) in m.chunks_exact(k).enumerate() {
        let v = dot(c, &good_ys[..k]);
        if i < targets.len() {
            out.push(v);
        } else if v != good_ys[k + i - targets.len()] {
            return None;
        }
    }
    Some((out, bad))
}

/// Robustly decode `rows` codewords of degree `< k` whose columns are `cols[i]` at point `xs[i]`,
/// within the unique decoding radius. Returns, row by row, the values at `targets`, and the
/// indices of disagreeing columns. Joint error location over a random `GF(3329^13)` combination
/// (weights hashed from `context` and all columns), then per-row verification on the agreeing set;
/// rows that disagree are decoded individually.
///
/// The output phase decodes the posts of `t̂` and of `W = X + M` with it ([`crate::protocol`]).
/// What it decodes may be secret in other uses, so it is returned in a buffer that is wiped when
/// dropped, and so is every intermediate copy of it here.
pub fn decode_columns(xs: &[F], k: usize, targets: &[F], cols: &[&[F]], context: &[u8]) -> Option<(Buffer, BTreeSet<usize>)> {
    let rows = cols.first()?.len();
    if xs.len() < k || cols.iter().any(|c| c.len() != rows) {
        return None;
    }
    let nt = targets.len();
    let mut transcript = Vec::with_capacity(cols.len() * rows * 2);
    for c in cols {
        for v in c.iter() {
            transcript.extend_from_slice(&v.0.to_le_bytes());
        }
    }
    let weights = Ext::sample_shake(b"pqtr/mpc/v2/joint-rs", &[context, &transcript], rows);
    let combined: Vec<Ext> = cols
        .iter()
        .map(|c| c.iter().zip(&weights).fold(Ext::ZERO, |acc, (&v, w)| acc + w.scale(v)))
        .collect();
    let located: BTreeSet<usize> = rs_locate_errors_ext(xs, k, &combined).unwrap_or_default().into_iter().collect();
    let good: Vec<usize> = (0..xs.len()).filter(|i| !located.contains(i)).collect();
    // Fast path: the agreeing set determines every row; then a column is bad iff it disagrees anywhere.
    if good.len() >= k {
        let basis: Vec<F> = good[..k].iter().map(|&i| xs[i]).collect();
        let mut all = targets.to_vec();
        all.extend_from_slice(xs);
        let m = interpolate(&basis, &all);
        let mut out = zeros(rows * nt);
        let mut bad = BTreeSet::new();
        let mut by = vec![F(0); k];
        for r in 0..rows {
            by.iter_mut().zip(&good).for_each(|(v, &i)| *v = cols[i][r]);
            for (j, c) in m.chunks_exact(k).enumerate() {
                let v = dot(c, &by);
                if j < nt {
                    out[r * nt + j] = v;
                } else if v != cols[j - nt][r] {
                    bad.insert(j - nt);
                }
            }
        }
        if bad.iter().all(|i| located.contains(i)) && 2 * bad.len() + k <= xs.len() {
            return Some((out, bad));
        }
    }
    // Slow path: decode every row on its own (unique radius) and take the union of disagreements.
    let mut out = Zeroizing::new(Vec::with_capacity(rows * nt));
    let mut bad = BTreeSet::new();
    for r in 0..rows {
        let ys: Vec<F> = cols.iter().map(|c| c[r]).collect();
        let (vals, b) = rs_decode_row_f(xs, k, targets, &ys)?;
        let vals = Zeroizing::new(vals);
        out.extend_from_slice(&vals);
        bad.extend(b);
    }
    Some((out, bad))
}
