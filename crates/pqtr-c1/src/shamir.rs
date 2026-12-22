//! Shamir sharing over `F_q` on a radix-2 evaluation domain, exact Lagrange combination, and
//! Reed-Solomon decoding with an agreement threshold (spec §4 step 5, §7, §9).
//!
//! The decoder is Gao's: extended Euclid on the vanishing polynomial and the interpolant. It
//! runs on random linear combinations of the columns and returns a polynomial only when at
//! least `agree_min` of the supplied points lie on it in each combination. With at
//! most `f` wrong points and `agree_min >= 2f + 1`, a returned polynomial of degree `<= f` is the
//! honest one (theorem.md Lemma A): it shares `f + 1` honest points with the honest polynomial.

use crate::field::ModCtx;
use crate::gauss::ShakeRng;
use crate::ring::primitive_root_of_unity;
use pqtr_arith::zq62::Fft62;
use pqtr_core::Hash;
use zeroize::Zeroize;

/// Random column combinations per decoding. A row off the honest polynomial passes one
/// combination with probability at most `1/q`, so with `m` rows a decoding goes wrong with
/// probability at most `m * q^-COMBINATIONS`: below `2^-128` for `q > 2^48` and `m <= 2^16`
/// (`c1v2_combination_count_meets_2_128`).
pub const COMBINATIONS: usize = 3;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DecodeError {
    /// No polynomial of the required degree has enough agreement among the points supplied so
    /// far. More points may change this.
    NotYetDecodable,
    /// An index is out of range or repeated, or the rows have different lengths.
    BadInput,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Decoded {
    /// The decoded polynomial vector evaluated at 0.
    pub value_at_zero: Vec<u64>,
    /// Positions (in the input order) whose rows lie on the decoded polynomial.
    pub agree: Vec<usize>,
    /// Positions whose rows do not.
    pub off: Vec<usize>,
}

#[derive(Clone, Debug)]
pub struct ShamirCtx {
    pub m: ModCtx,
    pub n: usize,
    /// Evaluation at every power of `omega`, a root of unity of order the first power of two
    /// above `n` (at least 4).
    domain: Fft62,
    /// Party `i` holds the evaluation at `alphas[i] = omega^(i + 1)`.
    pub alphas: Vec<u64>,
}

/// Coordinates evaluated together before their values are spread over the parties' rows.
const SHARE_BATCH: usize = 32;

fn trim(p: &mut Vec<u64>) {
    while p.len() > 1 && *p.last().unwrap() == 0 {
        p.pop();
    }
}

fn is_zero(p: &[u64]) -> bool {
    p.iter().all(|&c| c == 0)
}

impl ShamirCtx {
    pub fn new(q: u64, n: usize) -> Self {
        Self::over(ModCtx::new(q), n)
    }

    /// Sharing over a toy field ([`ModCtx::toy`]).
    #[cfg(test)]
    pub(crate) fn toy(q: u64, n: usize) -> Self {
        Self::over(ModCtx::toy(q), n)
    }

    fn over(m: ModCtx, n: usize) -> Self {
        assert!((1..2048).contains(&n));
        let q = m.q;
        let n_fft = (n + 1).next_power_of_two().max(4);
        let omega = primitive_root_of_unity(m, n_fft as u64);
        let mut alphas = Vec::with_capacity(n);
        let mut cur = omega;
        for _ in 0..n {
            alphas.push(cur);
            cur = m.mul(cur, omega);
        }
        Self {
            m,
            n,
            domain: Fft62::new(q, n_fft, omega),
            alphas,
        }
    }

    /// Share each entry of `secrets` with an independent uniform polynomial of degree `degree`.
    /// Returns `shares[party][coord]` and every coefficient, coordinate by coordinate:
    /// `coeffs[coord * (degree + 1) + k]` is the coefficient of `X^k` (the secret at `k = 0`).
    ///
    /// The coefficients are drawn coordinate by coordinate, lowest power first; each
    /// polynomial is evaluated on the whole domain by one transform.
    pub fn share_with_coeffs(
        &self,
        secrets: &[u64],
        degree: usize,
        rng: &mut ShakeRng,
    ) -> (Vec<Vec<u64>>, Vec<u64>) {
        let (width, size) = (degree + 1, self.domain.n());
        assert!(degree < size);
        let mut shares = vec![vec![0u64; secrets.len()]; self.n];
        let mut coeffs = vec![0u64; secrets.len() * width];
        let mut values = vec![0u64; SHARE_BATCH * size];
        for (batch, (secs, coef_rows)) in secrets
            .chunks(SHARE_BATCH)
            .zip(coeffs.chunks_mut(SHARE_BATCH * width))
            .enumerate()
        {
            for ((&sec, row), buf) in secs
                .iter()
                .zip(coef_rows.chunks_exact_mut(width))
                .zip(values.chunks_exact_mut(size))
            {
                row[0] = sec;
                for slot in &mut row[1..] {
                    *slot = rng.next_mod_q(self.m.q, self.m.q_bits);
                }
                buf[..width].copy_from_slice(row);
                buf[width..].fill(0);
                self.domain.evaluate(buf);
            }
            let first = batch * SHARE_BATCH;
            for (p, row) in shares.iter_mut().enumerate() {
                for (k, slot) in row[first..first + secs.len()].iter_mut().enumerate() {
                    *slot = values[k * size + p + 1];
                }
            }
        }
        values.zeroize();
        (shares, coeffs)
    }

    pub fn share(&self, secrets: &[u64], degree: usize, rng: &mut ShakeRng) -> Vec<Vec<u64>> {
        let (shares, mut coeffs) = self.share_with_coeffs(secrets, degree, rng);
        coeffs.zeroize();
        shares
    }

    #[inline]
    pub fn eval_poly(&self, coeffs: &[u64], x: u64) -> u64 {
        let mut acc = 0u64;
        for &c in coeffs.iter().rev() {
            acc = self.m.add(self.m.mul(acc, x), c);
        }
        acc
    }

    fn points_of(&self, parties: &[usize]) -> Option<Vec<u64>> {
        let mut seen = vec![false; self.n];
        let mut xs = Vec::with_capacity(parties.len());
        for &p in parties {
            if p >= self.n || seen[p] {
                return None;
            }
            seen[p] = true;
            xs.push(self.alphas[p]);
        }
        Some(xs)
    }

    /// Lagrange weights at 0 for distinct points `xs`.
    pub fn lagrange_at_zero_points(&self, xs: &[u64]) -> Option<Vec<u64>> {
        let m = self.m;
        let mut prod_all = 1u64;
        for &x in xs {
            prod_all = m.mul(prod_all, m.neg(x));
        }
        let mut denoms = Vec::with_capacity(xs.len());
        for (r, &xr) in xs.iter().enumerate() {
            let mut d = m.neg(xr);
            for (s, &x) in xs.iter().enumerate() {
                if s != r {
                    d = m.mul(d, m.sub(xr, x));
                }
            }
            denoms.push(d);
        }
        let inv = m.batch_inv(&denoms)?;
        Some(inv.into_iter().map(|i| m.mul(prod_all, i)).collect())
    }

    pub fn lagrange_at_zero(&self, parties: &[usize]) -> Option<Vec<u64>> {
        self.lagrange_at_zero_points(&self.points_of(parties)?)
    }

    /// Exact interpolation at 0 of the rows of `parties`. No consistency check.
    pub fn interpolate_at_zero(&self, parties: &[usize], rows: &[&[u64]]) -> Option<Vec<u64>> {
        if parties.len() != rows.len() || parties.is_empty() {
            return None;
        }
        let weights = self.lagrange_at_zero(parties)?;
        let cols = rows[0].len();
        let mut out = vec![0u64; cols];
        for (&w, row) in weights.iter().zip(rows) {
            if row.len() != cols {
                return None;
            }
            for (dst, &v) in out.iter_mut().zip(row.iter()) {
                *dst = self.m.add(*dst, self.m.mul(w, v));
            }
        }
        Some(out)
    }

    /// Exact interpolation of the rows of `parties`, evaluated at party `at`'s point.
    pub fn interpolate_at_party(&self, parties: &[usize], rows: &[&[u64]], at: usize) -> Option<Vec<u64>> {
        if parties.len() != rows.len() || parties.is_empty() || at >= self.n {
            return None;
        }
        let m = self.m;
        let xs = self.points_of(parties)?;
        let x0 = self.alphas[at];
        let mut nums = Vec::with_capacity(xs.len());
        let mut dens = Vec::with_capacity(xs.len());
        for (i, &xi) in xs.iter().enumerate() {
            let mut num = 1u64;
            let mut den = 1u64;
            for (j, &xj) in xs.iter().enumerate() {
                if i != j {
                    num = m.mul(num, m.sub(x0, xj));
                    den = m.mul(den, m.sub(xi, xj));
                }
            }
            nums.push(num);
            dens.push(den);
        }
        let inv = m.batch_inv(&dens)?;
        let cols = rows[0].len();
        let mut out = vec![0u64; cols];
        for ((&num, &iv), row) in nums.iter().zip(&inv).zip(rows) {
            let w = m.mul(num, iv);
            for (dst, &v) in out.iter_mut().zip(row.iter()) {
                *dst = m.add(*dst, m.mul(w, v));
            }
        }
        Some(out)
    }

    /// Coefficients of `prod (X - x_i)`, lowest first.
    fn vanishing(&self, xs: &[u64]) -> Vec<u64> {
        let m = self.m;
        let mut master = vec![0u64; xs.len() + 1];
        master[0] = 1;
        for (deg, &x) in xs.iter().enumerate() {
            let neg_x = m.neg(x);
            for j in (1..=deg + 1).rev() {
                master[j] = m.add(master[j - 1], m.mul(master[j], neg_x));
            }
            master[0] = m.mul(master[0], neg_x);
        }
        master
    }

    /// Coefficients of the polynomial of degree `< xs.len()` through `(xs[i], ys[i])`.
    pub fn interpolate_poly(&self, xs: &[u64], ys: &[u64]) -> Option<Vec<u64>> {
        let m = self.m;
        let k = xs.len();
        assert_eq!(k, ys.len());
        if k == 0 {
            return Some(vec![0]);
        }
        let master = self.vanishing(xs);
        let mut denoms = Vec::with_capacity(k);
        for i in 0..k {
            let mut d = 1u64;
            for j in 0..k {
                if i != j {
                    d = m.mul(d, m.sub(xs[i], xs[j]));
                }
            }
            denoms.push(d);
        }
        let inv = m.batch_inv(&denoms)?;
        let mut poly = vec![0u64; k];
        let mut quot = vec![0u64; k];
        for i in 0..k {
            let scale = m.mul(ys[i], inv[i]);
            if scale == 0 {
                continue;
            }
            quot[k - 1] = master[k];
            for j in (0..k - 1).rev() {
                quot[j] = m.add(master[j + 1], m.mul(quot[j + 1], xs[i]));
            }
            for j in 0..k {
                poly[j] = m.add(poly[j], m.mul(scale, quot[j]));
            }
        }
        Some(poly)
    }

    /// `(quotient, remainder)` of `a / b` for trimmed `b != 0`.
    fn divrem(&self, a: &[u64], b: &[u64]) -> (Vec<u64>, Vec<u64>) {
        let m = self.m;
        let db = b.len() - 1;
        if a.len() <= db {
            return (vec![0], a.to_vec());
        }
        let inv_lead = m.inv(b[db]).expect("trimmed divisor");
        let mut rem = a.to_vec();
        let mut quot = vec![0u64; a.len() - db];
        for shift in (0..quot.len()).rev() {
            let coeff = m.mul(rem[shift + db], inv_lead);
            quot[shift] = coeff;
            if coeff != 0 {
                for j in 0..=db {
                    rem[shift + j] = m.sub(rem[shift + j], m.mul(coeff, b[j]));
                }
            }
        }
        rem.truncate(db.max(1));
        trim(&mut rem);
        trim(&mut quot);
        (quot, rem)
    }

    fn poly_mul_sub(&self, a: &[u64], q: &[u64], b: &[u64]) -> Vec<u64> {
        // a - q * b
        let m = self.m;
        let mut out = vec![0u64; a.len().max(q.len() + b.len() - 1)];
        out[..a.len()].copy_from_slice(a);
        for (i, &qi) in q.iter().enumerate() {
            if qi == 0 {
                continue;
            }
            for (j, &bj) in b.iter().enumerate() {
                out[i + j] = m.sub(out[i + j], m.mul(qi, bj));
            }
        }
        trim(&mut out);
        out
    }

    /// Gao decoding: the polynomial of degree `< k` within the unique-decoding radius
    /// `floor((m - k) / 2)` of the points, if there is one.
    pub fn gao_decode(&self, xs: &[u64], ys: &[u64], k: usize) -> Option<Vec<u64>> {
        let m_pts = xs.len();
        if m_pts < k {
            return None;
        }
        let mut g1 = self.interpolate_poly(xs, ys)?;
        trim(&mut g1);
        if g1.len() <= k {
            return Some(g1);
        }
        let mut r0 = self.vanishing(xs);
        let mut r1 = g1;
        let mut v0 = vec![0u64];
        let mut v1 = vec![1u64];
        // Stop at the first remainder of degree < (m + k) / 2.
        let stop = (m_pts + k).div_ceil(2);
        while r1.len() > stop && !is_zero(&r1) {
            let (q, r2) = self.divrem(&r0, &r1);
            let v2 = self.poly_mul_sub(&v0, &q, &v1);
            r0 = r1;
            r1 = r2;
            v0 = v1;
            v1 = v2;
        }
        if is_zero(&v1) {
            return None;
        }
        let (f, rem) = self.divrem(&r1, &v1);
        if !is_zero(&rem) || f.len() > k {
            return None;
        }
        Some(f)
    }

    /// The coefficients of the [`COMBINATIONS`] random column combinations:
    /// `coeffs[j * cols + c]` multiplies column `c` in combination `j`.
    pub fn combination_coeffs(&self, seed: &Hash, cols: usize) -> Vec<u64> {
        let mut rng = ShakeRng::from_parts(&[b"c1v2/rs-combine", seed]);
        (0..COMBINATIONS * cols)
            .map(|_| rng.next_mod_q(self.m.q, self.m.q_bits))
            .collect()
    }

    /// Whether every row in `others` is, in every column, the evaluation at its point of the
    /// vector polynomial of degree `< k` through the `k` basis rows. The exact check, kept for
    /// tests to compare the combinations against.
    #[cfg(test)]
    pub(crate) fn rows_on_basis_polynomial(
        &self,
        basis_xs: &[u64],
        basis_rows: &[&[u64]],
        others: &[(u64, &[u64])],
    ) -> Option<bool> {
        let m = self.m;
        let k = basis_xs.len();
        let cols = basis_rows[0].len();
        let mut denoms = Vec::with_capacity(k);
        for i in 0..k {
            let mut d = 1u64;
            for j in 0..k {
                if i != j {
                    d = m.mul(d, m.sub(basis_xs[i], basis_xs[j]));
                }
            }
            denoms.push(d);
        }
        let inv = m.batch_inv(&denoms)?;
        let mut prefix = vec![1u64; k + 1];
        let mut acc = vec![0u64; cols];
        for &(x, row) in others {
            // w_i = prod_{j != i} (x - x_j) / prod_{j != i} (x_i - x_j)
            for j in 0..k {
                prefix[j + 1] = m.mul(prefix[j], m.sub(x, basis_xs[j]));
            }
            let mut suffix = 1u64;
            acc.fill(0);
            for i in (0..k).rev() {
                let w = m.mul(m.mul(prefix[i], suffix), inv[i]);
                suffix = m.mul(suffix, m.sub(x, basis_xs[i]));
                if w != 0 {
                    for (a, &v) in acc.iter_mut().zip(basis_rows[i]) {
                        *a = m.add(*a, m.mul(w, v));
                    }
                }
            }
            if acc.as_slice() != row {
                return Some(false);
            }
        }
        Some(true)
    }

    /// Decode interleaved rows (one row per party, all of the same length) as evaluations of a
    /// vector polynomial of degree `<= degree`, accepting only if at least `agree_min` rows lie
    /// on it (spec §9 steps 1-3).
    ///
    /// Rows are compared on [`COMBINATIONS`] random linear combinations of the columns, with
    /// coefficients derived from `seed`. `seed` must be fixed after the rows (a hash of every
    /// message decoded, as [`crate::release::combination_seed`]). With at most `f` rows off the
    /// honest polynomial and `agree_min >= 2f + 1`, the result is the honest polynomial and
    /// `off` is exactly the rows off it, except with probability `m * q^-COMBINATIONS` over the
    /// coefficients. With a seed the adversary knows in advance, an error in the kernel of the
    /// combinations passes (`c1v2_decoder_combinations_need_a_bound_seed`).
    pub fn decode_interleaved(
        &self,
        degree: usize,
        agree_min: usize,
        parties: &[usize],
        rows: &[&[u64]],
        seed: &Hash,
    ) -> Result<Decoded, DecodeError> {
        let k = degree + 1;
        if parties.len() != rows.len() {
            return Err(DecodeError::BadInput);
        }
        let xs = self.points_of(parties).ok_or(DecodeError::BadInput)?;
        let m_pts = xs.len();
        if m_pts < agree_min || m_pts < k {
            return Err(DecodeError::NotYetDecodable);
        }
        let cols = rows[0].len();
        if rows.iter().any(|r| r.len() != cols) {
            return Err(DecodeError::BadInput);
        }
        let (agree, off) = self.agreeing_rows(k, &xs, rows, seed)?;
        if agree.len() < agree_min || agree.len() < k {
            return Err(DecodeError::NotYetDecodable);
        }
        let chosen: Vec<usize> = agree[..k].iter().map(|&r| parties[r]).collect();
        let basis_rows: Vec<&[u64]> = agree[..k].iter().map(|&r| rows[r]).collect();
        let value_at_zero = self
            .interpolate_at_zero(&chosen, &basis_rows)
            .ok_or(DecodeError::BadInput)?;
        Ok(Decoded {
            value_at_zero,
            agree,
            off,
        })
    }

    /// The rows that lie on the decoded polynomial in each of the random combinations, and the
    /// rows that do not.
    #[allow(clippy::type_complexity)]
    fn agreeing_rows(
        &self,
        k: usize,
        xs: &[u64],
        rows: &[&[u64]],
        seed: &Hash,
    ) -> Result<(Vec<usize>, Vec<usize>), DecodeError> {
        let m = self.m;
        let m_pts = xs.len();
        let cols = rows[0].len();
        let coeffs = self.combination_coeffs(seed, cols);
        let mut ys = vec![vec![0u64; m_pts]; COMBINATIONS];
        for (r, row) in rows.iter().enumerate() {
            for j in 0..COMBINATIONS {
                let cj = &coeffs[j * cols..(j + 1) * cols];
                let mut acc = 0u64;
                for (&c, &v) in cj.iter().zip(row.iter()) {
                    acc = m.add(acc, m.mul(c, v));
                }
                ys[j][r] = acc;
            }
        }
        let mut agree_mask = vec![true; m_pts];
        for y in &ys {
            // Fast path: the first k points determine a polynomial that all points lie on.
            let head = self
                .interpolate_poly(&xs[..k], &y[..k])
                .ok_or(DecodeError::BadInput)?;
            let poly = if (k..m_pts).all(|r| self.eval_poly(&head, xs[r]) == y[r]) {
                head
            } else {
                self.gao_decode(xs, y, k)
                    .ok_or(DecodeError::NotYetDecodable)?
            };
            for r in 0..m_pts {
                if self.eval_poly(&poly, xs[r]) != y[r] {
                    agree_mask[r] = false;
                }
            }
        }
        let agree: Vec<usize> = (0..m_pts).filter(|&r| agree_mask[r]).collect();
        let off: Vec<usize> = (0..m_pts).filter(|&r| !agree_mask[r]).collect();
        Ok((agree, off))
    }
}
