//! Rows are packed polynomials, columns are validators. The first free
//! coordinates of an encoding are evaluations, not monomial coefficients.
use crate::{
    ext::{EXT_DEG, Ext, dot_ext},
    field::{Buffer, F, Q, zeros},
};
use zeroize::Zeroizing;

pub fn parties(n: usize) -> Vec<F> {
    (1..=n).map(|i| F(i as u16)).collect()
}
pub fn slots(w: usize) -> Vec<F> {
    (0..w).map(|i| F((Q - i as u16) % Q)).collect()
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

// A public matrix times a secret matrix with contiguous rows. Bound a
// partial sum by 256*(q-1)^2 + q-1 < 2^32 for vectorizable accumulation.
pub fn multiply(a: &[F], b: &[F], width: usize) -> Buffer {
    let inner = b.len() / width;
    assert_eq!(a.len() % inner, 0);
    let mut result = zeros(a.len() / inner * width);
    let mut sums = Zeroizing::new(vec![0u32; width]);
    for (row, out) in a.chunks_exact(inner).zip(result.chunks_mut(width)) {
        sums.fill(0);
        for (coefs, rows) in row.chunks(256).zip(b.chunks(256 * width)) {
            for (&F(x), values) in coefs.iter().zip(rows.chunks_exact(width)) {
                for (s, &F(y)) in sums.iter_mut().zip(values) {
                    *s += x as u32 * y as u32;
                }
            }
            for s in sums.iter_mut() {
                *s = F::reduce_u32(*s).0 as u32;
            }
        }
        for (r, &s) in out.iter_mut().zip(sums.iter()) {
            *r = F(s as u16);
        }
    }
    result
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

pub struct Code {
    n: usize,
    w: usize,
    degree: usize,
    free: usize,
    // From [slots, first free parties] to the rest.
    extend: Vec<F>,
    pub open: Vec<F>,
    // From first `degree + 1` parties to the remaining `n - (degree + 1)` parties.
    verify_tail: Vec<F>,
}
impl Code {
    pub fn new(n: usize, w: usize, degree: usize) -> Self {
        assert!(degree + 1 >= w && degree < n);
        let free = degree + 1 - w;
        let xs = parties(n);
        let beta = slots(w);
        let mut src = beta;
        src.extend_from_slice(&xs[..free]);
        let extend = interpolate(&src, &xs[free..]);
        let open = interpolate(&xs[..degree + 1], &beta_slots(w));
        let verify_tail = if degree + 1 < n {
            interpolate(&xs[..degree + 1], &xs[degree + 1..])
        } else {
            Vec::new()
        };
        Self {
            n,
            w,
            degree,
            free,
            extend,
            open,
            verify_tail,
        }
    }
    #[inline]
    pub fn n(&self) -> usize {
        self.n
    }
    #[inline]
    pub fn w(&self) -> usize {
        self.w
    }
    #[inline]
    pub fn degree(&self) -> usize {
        self.degree
    }
    #[inline]
    pub fn free(&self) -> usize {
        self.free
    }

    // values is row-major (`count` rows of `w` slots each). Return one
    // polynomial per row, evaluated at all n validators.
    pub fn share(&self, values: &[F]) -> Buffer {
        self.share_with_random(values, &random(self.free * (values.len() / self.w)))
    }

    /// Deterministic sharing given explicit `free * count` randomizer coordinates
    /// (row-major: `count` rows of `free` coordinates).
    pub fn share_with_random(&self, values: &[F], free_coords: &[F]) -> Buffer {
        let count = values.len() / self.w;
        assert_eq!(count * self.w, values.len());
        assert_eq!(free_coords.len(), self.free * count);
        if count == 0 {
            return zeros(0);
        }
        let mut coords = zeros((self.w + self.free) * count);
        for (i, &x) in values.iter().enumerate() {
            coords[(i % self.w) * count + (i / self.w)] = x;
        }
        if self.free > 0 {
            for (row_idx, r_row) in free_coords.chunks_exact(self.free).enumerate() {
                for (f_idx, &rv) in r_row.iter().enumerate() {
                    coords[(self.w + f_idx) * count + row_idx] = rv;
                }
            }
        }
        let rest = multiply(&self.extend, &coords, count);
        let mut out = zeros(count * self.n);
        for (j, col) in coords[self.w * count..]
            .chunks_exact(count)
            .chain(rest.chunks_exact(count))
            .enumerate()
        {
            for (row, &v) in out.chunks_exact_mut(self.n).zip(col) {
                row[j] = v;
            }
        }
        out
    }

    /// Share `count` extension-field packed rows (`count * w` slots in `Ext`).
    pub fn share_ext(&self, values: &[Ext]) -> Zeroizing<Vec<Ext>> {
        let count = values.len() / self.w;
        assert_eq!(count * self.w, values.len());
        let mut limbs_in = zeros(values.len());
        let mut out = Zeroizing::new(vec![Ext::ZERO; count * self.n]);
        for l in 0..EXT_DEG {
            for (dst, src) in limbs_in.iter_mut().zip(values) {
                *dst = src.0[l];
            }
            let shared_limb = self.share(&limbs_in);
            for (dst, &sv) in out.iter_mut().zip(shared_limb.iter()) {
                dst.0[l] = sv;
            }
        }
        out
    }

    pub fn reveal(&self, row: &[F]) -> Vec<F> {
        let k = self.degree + 1;
        self.open
            .chunks_exact(k)
            .map(|c| dot(c, &row[..k]))
            .collect()
    }

    pub fn reveal_ext(&self, row: &[Ext]) -> Vec<Ext> {
        let k = self.degree + 1;
        self.open
            .chunks_exact(k)
            .map(|c| dot_base_ext(c, &row[..k]))
            .collect()
    }

    /// Check that all `n` party shares lie on a polynomial of degree `<= self.degree`.
    pub fn check_degree(&self, row: &[F]) -> bool {
        if row.len() != self.n {
            return false;
        }
        let k = self.degree + 1;
        if k == self.n {
            return true;
        }
        let prefix = &row[..k];
        for (c, &expected) in self.verify_tail.chunks_exact(k).zip(&row[k..]) {
            if dot(c, prefix) != expected {
                return false;
            }
        }
        true
    }

    pub fn check_degree_ext(&self, row: &[Ext]) -> bool {
        if row.len() != self.n {
            return false;
        }
        let k = self.degree + 1;
        if k == self.n {
            return true;
        }
        let prefix = &row[..k];
        for (c, &expected) in self.verify_tail.chunks_exact(k).zip(&row[k..]) {
            if dot_base_ext(c, prefix) != expected {
                return false;
            }
        }
        true
    }

    // Vandermonde extraction supports full `n - f` capacity up to n <= 3328.
    pub fn capacity(&self, f: usize) -> usize {
        self.n - f
    }

    pub fn extract(&self, f: usize, count: usize, zero_slots: bool) -> Buffer {
        let mut out = zeros(count * self.n);
        let cap = self.capacity(f);
        for chunk in out.chunks_mut(cap * self.n) {
            let k = chunk.len() / self.n;
            let m = k + f;
            let values = if zero_slots {
                zeros(m * self.w)
            } else {
                random(m * self.w)
            };
            let dealt = self.share(&values);
            let matrix = vandermonde_extractor(k, m);
            chunk.copy_from_slice(&multiply(&matrix, &dealt, self.n));
        }
        out
    }
}

fn beta_slots(w: usize) -> Vec<F> {
    slots(w)
}

/// Evaluate the unique degree-(w - 1) polynomial with slot values `slot_vals`
/// at all `n` party points (using a precomputed `n x w` basis from `interpolate(&slots(w), &parties(n))`).
pub fn public_share_from_basis(basis_party_major: &[F], n: usize, w: usize, slot_vals: &[F]) -> Vec<F> {
    debug_assert_eq!(slot_vals.len(), w);
    debug_assert_eq!(basis_party_major.len(), n * w);
    basis_party_major
        .chunks_exact(w)
        .map(|b| dot(b, slot_vals))
        .collect()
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

/// Berlekamp-Massey over GF(3329^11) for joint multi-block error location.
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
    let _ = dot_ext;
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
