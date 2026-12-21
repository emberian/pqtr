//! Radix-2 FFT Shamir secret sharing over `F_q`, Lagrange interpolation with batch inversion,
//! and joint punctured Berlekamp-Welch Reed-Solomon error-and-erasure decoding.

use crate::field::ModCtx;
use crate::gauss::ShakeRng;
use crate::params::C1Params;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RsDecodeError {
    InsufficientShares { have: usize, need: usize },
    InvalidPartyIndex,
    DuplicatePartyIndex,
    TooManyErrors,
}

#[derive(Clone, Debug)]
pub struct ShamirCtx {
    pub m: ModCtx,
    pub n_parties: usize,
    pub threshold: usize,
    n_fft: usize,
    log_fft: u32,
    omega_fft: u64,
    /// Nonzero evaluation point `alpha[i] = omega_fft^(i + 1) mod q` for party `i in 0..n_parties`.
    pub alphas: Vec<u64>,
}

impl ShamirCtx {
    pub fn new(params: C1Params, n_parties: usize, threshold: usize) -> Self {
        assert!(n_parties >= threshold && threshold >= 1);
        assert!(n_parties < 2048, "FFT Shamir supports up to 2047 parties");
        let m = ModCtx::new(params.q);
        let (n_fft, log_fft, omega_fft) = if n_parties < 256 {
            (256usize, 8u32, params.omega_256)
        } else {
            (2048usize, 11u32, params.omega_2048)
        };
        assert_eq!(m.pow_ct(omega_fft, n_fft as u64, 16), 1);
        assert_eq!(m.pow_ct(omega_fft, (n_fft / 2) as u64, 16), params.q - 1);

        let mut alphas = Vec::with_capacity(n_parties);
        let mut cur = omega_fft;
        for _ in 0..n_parties {
            alphas.push(cur);
            cur = m.mul(cur, omega_fft);
        }
        Self {
            m,
            n_parties,
            threshold,
            n_fft,
            log_fft,
            omega_fft,
            alphas,
        }
    }

    /// Cyclic power-of-2 Cooley-Tukey radix-2 FFT evaluating `P(X) = sum_{j} coeffs[j] X^j`
    /// at `[1, omega_fft, omega_fft^2, ..., omega_fft^(n_fft - 1)]`.
    pub fn fft_eval(&self, coeffs: &[u64]) -> Vec<u64> {
        assert!(coeffs.len() <= self.n_fft);
        let mut a = vec![0u64; self.n_fft];
        a[..coeffs.len()].copy_from_slice(coeffs);

        let shift = usize::BITS - self.log_fft;
        for i in 0..self.n_fft {
            let j = i.reverse_bits() >> shift;
            if i < j {
                a.swap(i, j);
            }
        }

        let mut len = 1usize;
        while len < self.n_fft {
            let step_exp = (self.n_fft / (2 * len)) as u64;
            let w_step = self.m.pow_ct(self.omega_fft, step_exp, 16);
            let mut start = 0usize;
            while start < self.n_fft {
                let mut w = 1u64;
                for j in 0..len {
                    let u = a[start + j];
                    let v = self.m.mul(w, a[start + j + len]);
                    a[start + j] = self.m.add(u, v);
                    a[start + j + len] = self.m.sub(u, v);
                    w = self.m.mul(w, w_step);
                }
                start += 2 * len;
            }
            len <<= 1;
        }
        a
    }

    /// Share a slice of `F_q` secrets using independent random degree-`degree` polynomials
    /// (`degree = threshold - 1` normally; configurable for mutation testing!).
    /// Returns `shares[party][coord]` for `party in 0..n_parties`.
    pub fn share_scalars_with_degree(
        &self,
        secrets: &[u64],
        degree: usize,
        rng: &mut ShakeRng,
    ) -> Vec<Vec<u64>> {
        assert!(degree < self.n_fft);
        let mut out = vec![vec![0u64; secrets.len()]; self.n_parties];
        let mut poly = vec![0u64; degree + 1];
        for (c_idx, &sec) in secrets.iter().enumerate() {
            poly[0] = sec;
            for coeff in &mut poly[1..] {
                *coeff = rng.next_mod_q(self.m.q, self.m.q_bits);
            }
            let evals = self.fft_eval(&poly);
            // Party `i` sits at evaluation point `omega_fft^(i + 1) = evals[i + 1]`.
            for p in 0..self.n_parties {
                out[p][c_idx] = evals[p + 1];
            }
        }
        out
    }

    pub fn share_scalars(&self, secrets: &[u64], rng: &mut ShakeRng) -> Vec<Vec<u64>> {
        self.share_scalars_with_degree(secrets, self.threshold - 1, rng)
    }

    /// Compute Lagrange interpolation weights at `X = 0` for `parties` (`0-indexed`),
    /// using a single batch inversion.
    pub fn lagrange_weights_at_zero(&self, parties: &[usize]) -> Result<Vec<u64>, RsDecodeError> {
        let k = parties.len();
        if k == 0 {
            return Ok(Vec::new());
        }
        let mut xs = Vec::with_capacity(k);
        for (idx, &p) in parties.iter().enumerate() {
            if p >= self.n_parties {
                return Err(RsDecodeError::InvalidPartyIndex);
            }
            if parties[..idx].contains(&p) {
                return Err(RsDecodeError::DuplicatePartyIndex);
            }
            xs.push(self.alphas[p]);
        }
        // Numerator prefix product: prod_{s} (-x_s)
        // For each r: lambda_r = (prod_{s != r} (-x_s)) / (prod_{s != r} (x_r - x_s))
        // Note prod_{s != r} (-x_s) = (prod_all (-x_s)) * (-x_r)^{-1}, so we can fold `-x_r`
        // directly into the denominator `d_r = (-x_r) * prod_{s != r} (x_r - x_s)` and invert once!
        let mut prod_all_neg_x = 1u64;
        for &x in &xs {
            prod_all_neg_x = self.m.mul(prod_all_neg_x, self.m.neg(x));
        }
        let mut denoms = Vec::with_capacity(k);
        for r in 0..k {
            let xr = xs[r];
            let mut d = self.m.neg(xr);
            for (s, &xs_val) in xs.iter().enumerate() {
                if s != r {
                    d = self.m.mul(d, self.m.sub(xr, xs_val));
                }
            }
            denoms.push(d);
        }
        let inv_denoms = self
            .m
            .batch_inv(&denoms)
            .ok_or(RsDecodeError::DuplicatePartyIndex)?;
        Ok(inv_denoms
            .into_iter()
            .map(|inv_d| self.m.mul(prod_all_neg_x, inv_d))
            .collect())
    }

    /// Interpolate `C`-coordinate vectors at `X = 0` from an exact subset `parties` (`|parties| >= 1`).
    pub fn interpolate_subset_at_zero(
        &self,
        parties: &[usize],
        shares: &[&[u64]],
    ) -> Result<Vec<u64>, RsDecodeError> {
        assert_eq!(parties.len(), shares.len());
        let weights = self.lagrange_weights_at_zero(parties)?;
        let cols = shares.first().map_or(0, |s| s.len());
        let mut out = vec![0u64; cols];
        for (&w, row) in weights.iter().zip(shares) {
            assert_eq!(row.len(), cols);
            for (dst, &val) in out.iter_mut().zip(*row) {
                let term = self.m.mul(w, val);
                *dst = self.m.add(*dst, term);
            }
        }
        Ok(out)
    }

    /// Interpolate a single scalar polynomial of degree `<= k - 1` through `(xs[i], ys[i])`
    /// into power-basis coefficients `c[0..k]` (`O(k^2)`).
    fn interpolate_scalar_poly(&self, xs: &[u64], ys: &[u64]) -> Option<Vec<u64>> {
        let k = xs.len();
        assert_eq!(k, ys.len());
        // Master polynomial M(X) = prod_{i=0}^{k-1} (X - x_i) of degree k
        let mut master = vec![0u64; k + 1];
        master[0] = 1;
        for (deg, &x) in xs.iter().enumerate() {
            let neg_x = self.m.neg(x);
            for j in (1..=deg + 1).rev() {
                let term = self.m.mul(master[j], neg_x);
                master[j] = self.m.add(master[j - 1], term);
            }
            master[0] = self.m.mul(master[0], neg_x);
        }
        let mut denoms = Vec::with_capacity(k);
        for i in 0..k {
            let mut d = 1u64;
            for j in 0..k {
                if i != j {
                    d = self.m.mul(d, self.m.sub(xs[i], xs[j]));
                }
            }
            denoms.push(d);
        }
        let inv_denoms = self.m.batch_inv(&denoms)?;
        let mut poly = vec![0u64; k];
        let mut quot = vec![0u64; k];
        for i in 0..k {
            let scale = self.m.mul(ys[i], inv_denoms[i]);
            if scale == 0 {
                continue;
            }
            // Synthetic division of master(X) by (X - xs[i])
            let xi = xs[i];
            quot[k - 1] = master[k];
            for j in (0..k - 1).rev() {
                let prod = self.m.mul(quot[j + 1], xi);
                quot[j] = self.m.add(master[j + 1], prod);
            }
            for j in 0..k {
                let term = self.m.mul(scale, quot[j]);
                poly[j] = self.m.add(poly[j], term);
            }
        }
        Some(poly)
    }

    #[inline]
    fn eval_poly(&self, coeffs: &[u64], x: u64) -> u64 {
        let mut acc = 0u64;
        for &c in coeffs.iter().rev() {
            acc = self.m.add(self.m.mul(acc, x), c);
        }
        acc
    }

    /// Joint punctured Berlekamp-Welch Reed-Solomon decoder across `C`-column vectors.
    /// Corrects up to `floor((m - threshold) / 2)` arbitrary corrupted parties and rejects
    /// whenever more errors are present.
    pub fn decode_joint_rs(
        &self,
        parties: &[usize],
        shares: &[&[u64]],
    ) -> Result<Vec<u64>, RsDecodeError> {
        let m_cnt = parties.len();
        let t = self.threshold;
        if m_cnt < t {
            return Err(RsDecodeError::InsufficientShares {
                have: m_cnt,
                need: t,
            });
        }
        assert_eq!(m_cnt, shares.len());
        // Validate party indices & uniqueness
        let mut xs = Vec::with_capacity(m_cnt);
        for (idx, &p) in parties.iter().enumerate() {
            if p >= self.n_parties {
                return Err(RsDecodeError::InvalidPartyIndex);
            }
            if parties[..idx].contains(&p) {
                return Err(RsDecodeError::DuplicatePartyIndex);
            }
            xs.push(self.alphas[p]);
        }
        if m_cnt == t {
            return self.interpolate_subset_at_zero(parties, shares);
        }

        let cols = shares[0].len();
        // Build two deterministic independent F_q linear combinations across all columns
        // from the input transcript so decoding is 100% deterministic and joint across all 3kd columns.
        let mut seed_material = Vec::with_capacity(32);
        seed_material.extend_from_slice(&(m_cnt as u64).to_le_bytes());
        seed_material.extend_from_slice(&(cols as u64).to_le_bytes());
        if let Some(&first_val) = shares[0].first() {
            seed_material.extend_from_slice(&first_val.to_le_bytes());
        }
        let mut rng = ShakeRng::from_parts(&[b"pqtr/c1/rs-joint", &seed_material]);
        let mut y1 = vec![0u64; m_cnt];
        let mut y2 = vec![0u64; m_cnt];
        for c in 0..cols {
            let r1 = rng.next_mod_q(self.m.q, self.m.q_bits);
            let r2 = rng.next_mod_q(self.m.q, self.m.q_bits);
            for r in 0..m_cnt {
                let v = shares[r][c];
                y1[r] = self.m.add(y1[r], self.m.mul(r1, v));
                y2[r] = self.m.add(y2[r], self.m.mul(r2, v));
            }
        }

        // Fast happy-path check: interpolate degree <= t - 1 from first `t` shares and check remaining `m_cnt - t`
        let p1_fast = self
            .interpolate_scalar_poly(&xs[..t], &y1[..t])
            .ok_or(RsDecodeError::DuplicatePartyIndex)?;
        let p2_fast = self
            .interpolate_scalar_poly(&xs[..t], &y2[..t])
            .ok_or(RsDecodeError::DuplicatePartyIndex)?;
        let all_clean = (t..m_cnt).all(|r| {
            self.eval_poly(&p1_fast, xs[r]) == y1[r] && self.eval_poly(&p2_fast, xs[r]) == y2[r]
        });
        if all_clean {
            return self.interpolate_subset_at_zero(&parties[..t], &shares[..t]);
        }

        // Error path: homogeneous Berlekamp-Welch solver `Q(x_r) - y1_r * E(x_r) = 0`
        let e_max = (m_cnt - t) / 2;
        if e_max == 0 {
            // m_cnt == t + 1 can detect 1 error (`all_clean == false`), cannot uniquely correct 1 error!
            return Err(RsDecodeError::TooManyErrors);
        }
        let q_len = t + e_max; // deg(Q) <= t - 1 + e_max
        let e_len = e_max + 1; // deg(E) <= e_max
        let num_vars = q_len + e_len; // = t + 2 * e_max + 1 (either m_cnt + 1 or m_cnt)

        let mut mat = vec![vec![0u64; num_vars]; m_cnt];
        for r in 0..m_cnt {
            let x = xs[r];
            let mut xp = 1u64;
            for c in 0..q_len {
                mat[r][c] = xp;
                xp = self.m.mul(xp, x);
            }
            let neg_y = self.m.neg(y1[r]);
            let mut yxp = neg_y;
            for c in 0..e_len {
                mat[r][q_len + c] = yxp;
                yxp = self.m.mul(yxp, x);
            }
        }

        // Row-reduced echelon form over F_q
        let mut pivot_col_of_row = Vec::new();
        let mut is_pivot_col = vec![false; num_vars];
        let mut row = 0usize;
        for col in 0..num_vars {
            if row >= m_cnt {
                break;
            }
            let Some(piv) = (row..m_cnt).find(|&r| mat[r][col] != 0) else {
                continue;
            };
            mat.swap(row, piv);
            let inv_piv = self.m.inv(mat[row][col]).ok_or(RsDecodeError::TooManyErrors)?;
            for c in col..num_vars {
                mat[row][c] = self.m.mul(mat[row][c], inv_piv);
            }
            for r in 0..m_cnt {
                if r != row && mat[r][col] != 0 {
                    let factor = mat[r][col];
                    for c in col..num_vars {
                        let sub = self.m.mul(factor, mat[row][c]);
                        mat[r][c] = self.m.sub(mat[r][c], sub);
                    }
                }
            }
            pivot_col_of_row.push(col);
            is_pivot_col[col] = true;
            row += 1;
        }

        // Pick highest non-pivot column inside the E-block `[q_len..num_vars)` as free variable = 1
        let Some(free_col) = (q_len..num_vars).rev().find(|&c| !is_pivot_col[c]) else {
            return Err(RsDecodeError::TooManyErrors);
        };
        let mut sol = vec![0u64; num_vars];
        sol[free_col] = 1;
        for (r_idx, &pcol) in pivot_col_of_row.iter().enumerate() {
            if pcol < free_col {
                sol[pcol] = self.m.neg(mat[r_idx][free_col]);
            }
        }

        let mut q_poly = sol[..q_len].to_vec();
        let mut e_poly = sol[q_len..].to_vec();
        while q_poly.len() > 1 && *q_poly.last().unwrap() == 0 {
            q_poly.pop();
        }
        while e_poly.len() > 1 && *e_poly.last().unwrap() == 0 {
            e_poly.pop();
        }
        if e_poly.len() == 1 && e_poly[0] == 0 {
            return Err(RsDecodeError::TooManyErrors);
        }

        // Exact polynomial long division `P(X) = Q(X) / E(X)` over F_q
        let e_deg = e_poly.len() - 1;
        let q_deg = q_poly.len() - 1;
        if q_deg < e_deg && !(q_deg == 0 && q_poly[0] == 0) {
            return Err(RsDecodeError::TooManyErrors);
        }
        let p_poly = if q_deg == 0 && q_poly[0] == 0 {
            vec![0u64; 1]
        } else {
            let p_deg = q_deg - e_deg;
            if p_deg >= t {
                return Err(RsDecodeError::TooManyErrors);
            }
            let inv_lead = self
                .m
                .inv(*e_poly.last().unwrap())
                .ok_or(RsDecodeError::TooManyErrors)?;
            let mut rem = q_poly;
            let mut quot = vec![0u64; p_deg + 1];
            for shift in (0..=p_deg).rev() {
                let coeff = self.m.mul(rem[shift + e_deg], inv_lead);
                quot[shift] = coeff;
                if coeff != 0 {
                    for j in 0..=e_deg {
                        let sub = self.m.mul(coeff, e_poly[j]);
                        rem[shift + j] = self.m.sub(rem[shift + j], sub);
                    }
                }
            }
            if rem.iter().any(|&v| v != 0) {
                return Err(RsDecodeError::TooManyErrors);
            }
            quot
        };

        // Identify all clean indices agreeing with P(x_r) == y1_r
        let clean_indices: Vec<usize> = (0..m_cnt)
            .filter(|&r| self.eval_poly(&p_poly, xs[r]) == y1[r])
            .collect();
        if clean_indices.len() < m_cnt - e_max || clean_indices.len() < t {
            return Err(RsDecodeError::TooManyErrors);
        }

        // Cross-check second independent projection `y2` across ALL clean indices!
        let clean_xs: Vec<u64> = clean_indices[..t].iter().map(|&r| xs[r]).collect();
        let clean_y2: Vec<u64> = clean_indices[..t].iter().map(|&r| y2[r]).collect();
        let p2_recovered = self
            .interpolate_scalar_poly(&clean_xs, &clean_y2)
            .ok_or(RsDecodeError::TooManyErrors)?;
        for &r in &clean_indices[t..] {
            if self.eval_poly(&p2_recovered, xs[r]) != y2[r] {
                return Err(RsDecodeError::TooManyErrors);
            }
        }

        // Interpolate full C-coordinate vector at 0 from the first `t` verified-clean shares
        let chosen_parties: Vec<usize> = clean_indices[..t].iter().map(|&r| parties[r]).collect();
        let chosen_shares: Vec<&[u64]> = clean_indices[..t].iter().map(|&r| shares[r]).collect();
        self.interpolate_subset_at_zero(&chosen_parties, &chosen_shares)
    }
}
