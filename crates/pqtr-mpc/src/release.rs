//! Robust threshold release reconstruction, `KeyValid` (+ optional `ZTag`) checking,
//! bad-share attribution, and Guruswami-Sudan list decoding beyond the unique RS radius.
use crate::{
    Params,
    ext::Ext,
    field::{Buffer, F, Q, zeros},
    ring::{self, ZTag},
    sharing::{
        dot, interpolate, rs_decode_row_f, rs_locate_errors_ext, slots,
    },
};
use pqtr_core::shake256;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

#[derive(Clone, Debug)]
pub struct Share {
    pub(crate) index: usize,
    pub(crate) data: Buffer,
}
impl Share {
    pub fn index(&self) -> usize {
        self.index
    }
    /// Create a share from raw field elements (used by tests and adversarial fault injection).
    pub fn from_raw(index: usize, data: Vec<F>) -> Self {
        Self {
            index,
            data: Zeroizing::new(data),
        }
    }
    pub fn fields(&self) -> &[F] {
        &self.data
    }
    /// Little-endian 12-bit fields. The authenticated sender supplies the index.
    pub fn payload(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(vec![0; (12 * self.data.len()).div_ceil(8)]);
        let even = self.data.len() & !1;
        ring::encode(&self.data[..even], &mut out[..even / 2 * 3]);
        if even != self.data.len() {
            out[even / 2 * 3..].copy_from_slice(&self.data[even].0.to_le_bytes())
        }
        out
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReleaseError {
    Insufficient,
    InvalidShare,
    Duplicate,
    Uncorrectable,
    InvalidKey,
    InvalidZTag,
}

/// Reconstructed decapsulation key together with the exact sorted validator indices
/// whose submitted shares disagreed with the unique valid key polynomials (slashable).
pub struct ReleaseReport {
    pub dk: Zeroizing<[u8; 2400]>,
    pub bad_validators: Vec<usize>,
}

impl Params {
    pub fn parse_share(self, index: usize, bytes: &[u8]) -> Result<Share, ReleaseError> {
        if index >= self.n || bytes.len() != self.release_bytes() {
            return Err(ReleaseError::InvalidShare);
        }
        let mut data = zeros(self.outputs() + self.z_blocks());
        for (pair, b) in data.chunks_mut(2).zip(bytes.chunks(3)) {
            if pair.len() == 2 {
                let [x, y] = ring::unpack(b);
                pair[0] = F(x);
                pair[1] = F(y);
            } else {
                pair[0] = F(u16::from_le_bytes([b[0], b[1]]));
            }
            if pair.iter().any(|x| x.0 >= Q) {
                return Err(ReleaseError::InvalidShare);
            }
        }
        Ok(Share { index, data })
    }

    /// Reconstruct `dk` within the unique Reed-Solomon radius `floor((votes.len() - (D + 1)) / 2)`
    /// via joint multi-block decoding over `GF(3329^11)`.
    pub fn release(
        self,
        ek: &[u8; 1184],
        votes: &[Share],
    ) -> Result<Zeroizing<[u8; 2400]>, ReleaseError> {
        Ok(self.release_attributed(ek, None, votes)?.dk)
    }

    /// Reconstruct `dk` and identify every validator in `votes` that submitted an invalid share.
    ///
    /// First attempts fast joint multi-block unique Reed-Solomon decoding over `GF(3329^11)`.
    /// If the number of corrupted shares exceeds `floor((votes.len() - (D + 1)) / 2)` and
    /// `z_tag` is supplied (so both `ŝ` and `z` are cryptographically bound), falls back to
    /// Guruswami-Sudan list decoding + `KeyValid` + `ZValid` up to `f` corrupted shares.
    pub fn release_attributed(
        self,
        ek: &[u8; 1184],
        z_tag: Option<&ZTag>,
        votes: &[Share],
    ) -> Result<ReleaseReport, ReleaseError> {
        let k = self.threshold();
        if votes.len() < k {
            return Err(ReleaseError::Insufficient);
        }
        let mut seen = vec![false; self.n];
        let mut xs = Vec::with_capacity(votes.len());
        let blocks = self.outputs() + self.z_blocks();
        let mut vote_transcript = Vec::with_capacity(votes.len() * (4 + blocks * 2));
        for v in votes {
            if v.index >= self.n || v.data.len() != blocks {
                return Err(ReleaseError::InvalidShare);
            }
            if seen[v.index] {
                return Err(ReleaseError::Duplicate);
            }
            seen[v.index] = true;
            xs.push(F((v.index + 1) as u16));
            vote_transcript.extend_from_slice(&(v.index as u32).to_le_bytes());
            for &f_el in v.data.iter() {
                vote_transcript.extend_from_slice(&f_el.0.to_le_bytes());
            }
        }

        // 1. Fast joint multi-block unique RS decoding over GF(3329^11).
        let weights_ext = Ext::sample_shake(
            b"pqtr/mpc/v1/release-joint-rs",
            &[ek, &vote_transcript],
            blocks,
        );
        let mut combined = Zeroizing::new(vec![Ext::ZERO; votes.len()]);
        for (pos, vote) in votes.iter().enumerate() {
            let mut acc = Ext::ZERO;
            for (b_idx, &val) in vote.data.iter().enumerate() {
                acc = acc + weights_ext[b_idx].scale(val);
            }
            combined[pos] = acc;
        }

        let mut unique_rs_key_err = None;
        if let Some(bad_positions) = rs_locate_errors_ext(&xs, k, &combined) {
            let mut is_bad = vec![false; votes.len()];
            for &bp in &bad_positions {
                is_bad[bp] = true;
            }
            let good_xs: Vec<F> = xs
                .iter()
                .enumerate()
                .filter_map(|(i, &x)| (!is_bad[i]).then_some(x))
                .collect();
            if good_xs.len() >= k {
                match self.assemble_and_check(ek, z_tag, votes, &xs, &good_xs[..k], &is_bad) {
                    Ok(report) => return Ok(report),
                    Err(e @ (ReleaseError::InvalidKey | ReleaseError::InvalidZTag)) => {
                        unique_rs_key_err = Some(e);
                    }
                    Err(_) => {}
                }
            }
        }

        // 2. Beyond unique RS radius (or if a rushing coalition hijacked unique RS on `z`):
        //    Guruswami-Sudan list decoding + KeyValid + ZValid.
        if let Some(zt) = z_tag {
            let min_agree = votes.len().saturating_sub(self.f);
            if min_agree >= k
                && min_agree * min_agree > votes.len() * self.d
                && let Some(report) =
                    self.gs_list_release(ek, zt, votes, &xs, &vote_transcript, min_agree)?
            {
                return Ok(report);
            }
        }

        Err(unique_rs_key_err.unwrap_or(ReleaseError::Uncorrectable))
    }

    fn assemble_and_check(
        self,
        ek: &[u8; 1184],
        z_tag: Option<&ZTag>,
        votes: &[Share],
        all_xs: &[F],
        basis_xs: &[F],
        initial_bad_mask: &[bool],
    ) -> Result<ReleaseReport, ReleaseError> {
        let k = self.threshold();
        let blocks = self.outputs() + self.z_blocks();
        let target_slots = slots(self.w);
        let mut dst = target_slots.clone();
        dst.extend_from_slice(all_xs);
        let interp_all = interpolate(basis_xs, &dst);

        let mut decoded = zeros(blocks * self.w);
        let mut basis_ys = zeros(k);
        let mut bad_mask = vec![false; votes.len()];

        // Map `basis_xs` back to their positions in `votes`.
        let basis_positions: Vec<usize> = basis_xs
            .iter()
            .map(|&bx| all_xs.iter().position(|&ax| ax == bx).unwrap())
            .collect();

        for (b_idx, chunk) in decoded.chunks_exact_mut(self.w).enumerate() {
            for (j, &pos) in basis_positions.iter().enumerate() {
                basis_ys[j] = votes[pos].data[b_idx];
            }
            for (r, coefs) in interp_all.chunks_exact(k).enumerate() {
                let val = dot(coefs, &basis_ys);
                if r < self.w {
                    chunk[r] = val;
                } else {
                    let vote_pos = r - self.w;
                    if val != votes[vote_pos].data[b_idx] {
                        bad_mask[vote_pos] = true;
                    }
                }
            }
        }

        // Verify consistent support with initial locator when invoked from unique RS.
        for (i, &init_b) in initial_bad_mask.iter().enumerate() {
            if !init_b && bad_mask[i] {
                return Err(ReleaseError::Uncorrectable);
            }
        }

        let mut dk = Zeroizing::new([0u8; 2400]);
        ring::encode(&decoded[..768], &mut dk[..1152]);
        dk[1152..2336].copy_from_slice(ek);
        dk[2336..2368].copy_from_slice(&libcrux_sha3::sha256(ek));
        let mut z_bytes = Zeroizing::new([0u8; 32]);
        for (b, x) in z_bytes
            .iter_mut()
            .zip(&decoded[self.outputs() * self.w..])
        {
            *b = u8::try_from(x.0).map_err(|_| ReleaseError::InvalidKey)?;
        }
        dk[2368..].copy_from_slice(&*z_bytes);

        let mut s_check = zeros(768);
        s_check.copy_from_slice(&decoded[..768]);
        validate_short_s_and_e(ek, &mut s_check)?;

        if let Some(zt) = z_tag {
            let rho: [u8; 32] = ek[1152..].try_into().unwrap();
            if !zt.verify(rho, &z_bytes) {
                return Err(ReleaseError::InvalidZTag);
            }
        }

        let mut bad_validators: Vec<usize> = votes
            .iter()
            .enumerate()
            .filter_map(|(pos, v)| bad_mask[pos].then_some(v.index))
            .collect();
        bad_validators.sort_unstable();
        Ok(ReleaseReport { dk, bad_validators })
    }

    fn gs_list_release(
        self,
        ek: &[u8; 1184],
        z_tag: &ZTag,
        votes: &[Share],
        xs: &[F],
        vote_transcript: &[u8],
        min_agree: usize,
    ) -> Result<Option<ReleaseReport>, ReleaseError> {
        let Some((mult_s, list_l, weight_w)) = find_gs_params(xs.len(), self.d, min_agree, 6) else {
            return Ok(None);
        };
        let blocks = self.outputs() + self.z_blocks();
        let k = self.threshold();
        let target_slots = slots(self.w);

        // Up to 7 deterministic SHAKE256 linear combinations in GF(3329), followed by
        // per-block unique RS cleanup on the >= min_agree agreement set (< 2^-128 miss rate).
        let mut raw_coins = vec![0u8; 7 * blocks * 2];
        shake256(
            &[b"pqtr/mpc/v1/gs-list-coins", ek, &z_tag.0, vote_transcript],
            &mut raw_coins,
        );

        for trial in 0..7 {
            let slice = &raw_coins[trial * blocks * 2..(trial + 1) * blocks * 2];
            let coeffs: Vec<F> = slice
                .chunks_exact(2)
                .map(|b| F::reduce_u32(u16::from_le_bytes([b[0], b[1]]) as u32))
                .collect();
            let ys: Vec<F> = votes
                .iter()
                .map(|v| dot(&coeffs, &v.data))
                .collect();

            let candidates = gs_decode_univariate(xs, &ys, self.d, min_agree, mult_s, list_l, weight_w);
            for poly in candidates {
                let agree_positions: Vec<usize> = xs
                    .iter()
                    .zip(&ys)
                    .enumerate()
                    .filter_map(|(i, (&x, &y))| (eval_poly(&poly, x) == y).then_some(i))
                    .collect();
                if agree_positions.len() < min_agree {
                    continue;
                }
                let sub_xs: Vec<F> = agree_positions.iter().map(|&i| xs[i]).collect();
                // Clean any residual 1/3329 lucky collision per block via unique RS on `sub_xs`.
                let mut decoded = zeros(blocks * self.w);
                let mut ok = true;
                let mut true_basis_xs: Option<Vec<F>> = None;
                for (b_idx, chunk) in decoded.chunks_exact_mut(self.w).enumerate() {
                    let sub_row: Vec<F> =
                        agree_positions.iter().map(|&i| votes[i].data[b_idx]).collect();
                    match rs_decode_row_f(&sub_xs, k, &target_slots, &sub_row) {
                        Some((vals, bad_in_sub)) => {
                            chunk.copy_from_slice(&vals);
                            if true_basis_xs.is_none() {
                                let mut is_sub_bad = vec![false; sub_xs.len()];
                                for bi in bad_in_sub {
                                    is_sub_bad[bi] = true;
                                }
                                let clean_xs: Vec<F> = sub_xs
                                    .iter()
                                    .enumerate()
                                    .filter_map(|(idx, &sx)| (!is_sub_bad[idx]).then_some(sx))
                                    .collect();
                                if clean_xs.len() >= k {
                                    true_basis_xs = Some(clean_xs[..k].to_vec());
                                }
                            }
                        }
                        None => {
                            ok = false;
                            break;
                        }
                    }
                }
                if !ok {
                    continue;
                }
                // Check KeyValid + ZValid on `decoded` and attribute all bad voters across `votes`.
                let mut s_check = zeros(768);
                s_check.copy_from_slice(&decoded[..768]);
                if validate_short_s_and_e(ek, &mut s_check).is_err() {
                    continue;
                }
                let mut z_bytes = Zeroizing::new([0u8; 32]);
                let mut z_ok = true;
                for (b, x) in z_bytes
                    .iter_mut()
                    .zip(&decoded[self.outputs() * self.w..])
                {
                    match u8::try_from(x.0) {
                        Ok(bv) => *b = bv,
                        Err(_) => {
                            z_ok = false;
                            break;
                        }
                    }
                }
                if !z_ok || !z_tag.verify(ek[1152..].try_into().unwrap(), &z_bytes) {
                    continue;
                }

                // Reconstruct each block's exact degree-D evaluations at all `xs` to identify every liar.
                let mut dk = Zeroizing::new([0u8; 2400]);
                ring::encode(&decoded[..768], &mut dk[..1152]);
                dk[1152..2336].copy_from_slice(ek);
                dk[2336..2368].copy_from_slice(&libcrux_sha3::sha256(ek));
                dk[2368..].copy_from_slice(&*z_bytes);

                // Attribute bad validators by checking agreement against the unique degree-D codewords.
                let mut bad_mask = vec![false; votes.len()];
                for (b_idx, chunk) in decoded.chunks_exact(self.w).enumerate() {
                    let sub_row: Vec<F> =
                        agree_positions.iter().map(|&i| votes[i].data[b_idx]).collect();
                    let (_, sub_bad) = rs_decode_row_f(&sub_xs, k, &target_slots, &sub_row).unwrap();
                    let mut is_sub_bad = vec![false; sub_xs.len()];
                    for bi in sub_bad {
                        is_sub_bad[bi] = true;
                    }
                    let mut clean_xs = Vec::with_capacity(k);
                    let mut clean_ys = Vec::with_capacity(k);
                    for (idx, &pos) in agree_positions.iter().enumerate() {
                        if !is_sub_bad[idx] && clean_xs.len() < k {
                            clean_xs.push(xs[pos]);
                            clean_ys.push(votes[pos].data[b_idx]);
                        }
                    }
                    let _ = chunk;
                    let eval_all = interpolate(&clean_xs, xs);
                    for (vote_pos, coefs) in eval_all.chunks_exact(k).enumerate() {
                        if dot(coefs, &clean_ys) != votes[vote_pos].data[b_idx] {
                            bad_mask[vote_pos] = true;
                        }
                    }
                }
                let mut bad_validators: Vec<usize> = votes
                    .iter()
                    .enumerate()
                    .filter_map(|(pos, v)| bad_mask[pos].then_some(v.index))
                    .collect();
                bad_validators.sort_unstable();
                return Ok(Some(ReleaseReport { dk, bad_validators }));
            }
        }
        Ok(None)
    }
}

/// Full `KeyValid` check on a serialized `(ek, dk)` pair:
/// verifies canonical 12-bit encodings of `t̂` and `ŝ`, embedded `ek` and `SHA3-256(ek)` inside `dk`,
/// and shortness `s, e in [-2, 2]^768`.
pub fn validate_dk_against_ek(ek: &[u8; 1184], dk: &[u8; 2400]) -> Result<(), ReleaseError> {
    if !bool::from(dk[1152..2336].ct_eq(ek)) {
        return Err(ReleaseError::InvalidKey);
    }
    let expected_hash = libcrux_sha3::sha256(ek);
    if !bool::from(dk[2336..2368].ct_eq(&expected_hash)) {
        return Err(ReleaseError::InvalidKey);
    }
    let mut s_hat = zeros(768);
    if !ring::decode_canonical(&dk[..1152], &mut s_hat) {
        return Err(ReleaseError::InvalidKey);
    }
    validate_short_s_and_e(ek, &mut s_hat)
}

pub(crate) fn validate_short_s_and_e(ek: &[u8; 1184], s: &mut [F]) -> Result<(), ReleaseError> {
    let mut neg_e = zeros(768);
    for (v, x) in neg_e
        .iter_mut()
        .zip(ek[..1152].chunks_exact(3).flat_map(ring::unpack))
    {
        if x >= Q {
            return Err(ReleaseError::InvalidKey);
        }
        *v = F(0) - F(x);
    }
    ring::Matrix::expand(ek[1152..].try_into().unwrap()).add_product(s, &mut neg_e);
    ring::inverse(s);
    ring::inverse(&mut neg_e);
    if s.iter().chain(neg_e.iter()).any(|v| v.0 > 2 && v.0 < Q - 2) {
        return Err(ReleaseError::InvalidKey);
    }
    Ok(())
}

// --- Guruswami-Sudan multiplicity interpolation & Roth-Ruckenstein root finder over GF(3329) ---

fn find_gs_params(
    n: usize,
    degree: usize,
    min_agree: usize,
    max_mult: usize,
) -> Option<(usize, usize, usize)> {
    for s in 1..=max_mult {
        let w_deg = s * min_agree - 1;
        let list_l = w_deg.checked_div(degree).unwrap_or(w_deg);
        if list_l == 0 {
            continue;
        }
        let monoms: usize = (0..=list_l).map(|j| w_deg - degree * j + 1).sum();
        let eqs = n * s * (s + 1) / 2;
        if monoms > eqs {
            return Some((s, list_l, w_deg));
        }
    }
    None
}

fn eval_poly(coeffs_low_to_high: &[F], x: F) -> F {
    coeffs_low_to_high
        .iter()
        .rev()
        .fold(F(0), |acc, &c| acc * x + c)
}

static BINOM: std::sync::LazyLock<[[F; 64]; 64]> = std::sync::LazyLock::new(|| {
    let mut b = [[F(0); 64]; 64];
    for n in 0..64 {
        b[n][0] = F(1);
        b[n][n] = F(1);
        for k in 1..n {
            b[n][k] = b[n - 1][k - 1] + b[n - 1][k];
        }
    }
    b
});

/// Guruswami-Sudan list decoding over GF(3329): returns all polynomials `P(X)` of degree `<= degree`
/// agreeing with `(xs, ys)` in at least `min_agree` points.
fn gs_decode_univariate(
    xs: &[F],
    ys: &[F],
    degree: usize,
    min_agree: usize,
    mult_s: usize,
    list_l: usize,
    weight_w: usize,
) -> Vec<Vec<F>> {
    let mut monoms = Vec::new();
    for j in 0..=list_l {
        let max_i = weight_w - degree * j;
        for i in 0..=max_i {
            monoms.push((i, j));
        }
    }
    let cols = monoms.len();
    let rows = xs.len() * mult_s * (mult_s + 1) / 2;
    assert!(cols > rows && list_l < 64 && weight_w < 64);

    // Build Hasse-derivative vanishing matrix M * q_vec = 0.
    let binom = &*BINOM;
    let mut mat = vec![F(0); rows * cols];
    let mut r_idx = 0;
    for (&x, &y) in xs.iter().zip(ys) {
        let mut x_pows = vec![F(1); weight_w + 1];
        for p in 1..=weight_w {
            x_pows[p] = x_pows[p - 1] * x;
        }
        let mut y_pows = vec![F(1); list_l + 1];
        for p in 1..=list_l {
            y_pows[p] = y_pows[p - 1] * y;
        }
        for u in 0..mult_s {
            for v in 0..(mult_s - u) {
                let row = &mut mat[r_idx * cols..(r_idx + 1) * cols];
                for (c_idx, &(i, j)) in monoms.iter().enumerate() {
                    if i >= u && j >= v {
                        row[c_idx] = binom[i][u] * binom[j][v] * x_pows[i - u] * y_pows[j - v];
                    }
                }
                r_idx += 1;
            }
        }
    }

    // Row-reduce `mat` to find a nonzero vector in the right nullspace.
    let mut pivot_col = Vec::with_capacity(rows);
    let mut r = 0usize;
    for c in 0..cols {
        if r == rows {
            break;
        }
        let Some(piv) = (r..rows).find(|&rr| mat[rr * cols + c] != F(0)) else {
            continue;
        };
        if piv != r {
            for k in c..cols {
                mat.swap(r * cols + k, piv * cols + k);
            }
        }
        let inv = mat[r * cols + c].inv();
        for k in c..cols {
            mat[r * cols + k] = mat[r * cols + k] * inv;
        }
        for rr in 0..rows {
            if rr != r && mat[rr * cols + c] != F(0) {
                let factor = mat[rr * cols + c];
                for k in c..cols {
                    let v = mat[r * cols + k] * factor;
                    mat[rr * cols + k] = mat[rr * cols + k] - v;
                }
            }
        }
        pivot_col.push(c);
        r += 1;
    }

    let mut is_piv = vec![false; cols];
    for &pc in &pivot_col {
        is_piv[pc] = true;
    }
    let Some(free_col) = (0..cols).find(|&c| !is_piv[c]) else {
        return Vec::new();
    };
    let mut q_vec = vec![F(0); cols];
    q_vec[free_col] = F(1);
    for (row_idx, &pc) in pivot_col.iter().enumerate() {
        q_vec[pc] = F(0) - mat[row_idx * cols + free_col];
    }

    // Assemble Q(X, Y) = sum_{j=0}^L Q_j(X) Y^j.
    let mut q_biv: Vec<Vec<F>> = (0..=list_l)
        .map(|j| vec![F(0); weight_w - degree * j + 1])
        .collect();
    for (c_idx, &(i, j)) in monoms.iter().enumerate() {
        q_biv[j][i] = q_vec[c_idx];
    }

    // Roth-Ruckenstein recursive Y-root finder for degree <= `degree`.
    let mut prefix = Vec::with_capacity(degree + 1);
    let mut found = Vec::new();
    rr_find_roots(&q_biv, degree, &mut prefix, &mut found);
    found.retain(|poly| {
        xs.iter()
            .zip(ys)
            .filter(|&(&x, &y)| eval_poly(poly, x) == y)
            .count()
            >= min_agree
    });
    found.dedup();
    found
}

fn rr_find_roots(
    q_biv: &[Vec<F>],
    max_deg: usize,
    prefix: &mut Vec<F>,
    out: &mut Vec<Vec<F>>,
) {
    // Strip highest common power X^r dividing all Q_j(X).
    let min_val = q_biv
        .iter()
        .filter_map(|qj| qj.iter().position(|&c| c != F(0)))
        .min();
    let Some(shift) = min_val else {
        // Identically zero after substitution => current prefix is already an exact root!
        let mut poly = prefix.clone();
        poly.resize(max_deg + 1, F(0));
        out.push(poly);
        return;
    };
    let stripped: Vec<Vec<F>> = q_biv
        .iter()
        .map(|qj| {
            if qj.len() > shift {
                qj[shift..].to_vec()
            } else {
                vec![F(0)]
            }
        })
        .collect();

    // Evaluate Q_stripped(0, Y) = sum_j stripped[j][0] * Y^j.
    let y_poly: Vec<F> = stripped.iter().map(|qj| qj[0]).collect();
    if prefix.len() == max_deg {
        for cand in 0..Q {
            let y0 = F(cand);
            if eval_poly(&y_poly, y0) == F(0) {
                let mut poly = prefix.clone();
                poly.push(y0);
                // Check Q_stripped(X, y0) == 0 identically.
                if is_exact_constant_root(&stripped, y0) {
                    out.push(poly);
                }
            }
        }
        return;
    }

    let binom = &*BINOM;
    let l_deg = stripped.len() - 1;
    for cand in 0..Q {
        let y0 = F(cand);
        if eval_poly(&y_poly, y0) != F(0) {
            continue;
        }
        // Substitute Y <- y0 + X * Y1:
        // (y0 + X*Y1)^j = sum_{m=0}^j binom[j][m] * y0^(j - m) * X^m * Y1^m.
        let mut y0_pows = vec![F(1); l_deg + 1];
        for p in 1..=l_deg {
            y0_pows[p] = y0_pows[p - 1] * y0;
        }
        let mut next_q: Vec<Vec<F>> = vec![Vec::new(); l_deg + 1];
        for (j, qj) in stripped.iter().enumerate() {
            for m in 0..=j {
                let scale = binom[j][m] * y0_pows[j - m];
                if scale == F(0) {
                    continue;
                }
                let needed = qj.len() + m;
                if next_q[m].len() < needed {
                    next_q[m].resize(needed, F(0));
                }
                for (i, &c) in qj.iter().enumerate() {
                    if c != F(0) {
                        next_q[m][i + m] = next_q[m][i + m] + c * scale;
                    }
                }
            }
        }
        for qm in &mut next_q {
            if qm.is_empty() {
                qm.push(F(0));
            }
        }
        prefix.push(y0);
        rr_find_roots(&next_q, max_deg, prefix, out);
        prefix.pop();
    }
}

fn is_exact_constant_root(q_biv: &[Vec<F>], y0: F) -> bool {
    let max_x = q_biv.iter().map(Vec::len).max().unwrap_or(0);
    let mut y_pows = vec![F(1); q_biv.len()];
    for p in 1..q_biv.len() {
        y_pows[p] = y_pows[p - 1] * y0;
    }
    for i in 0..max_x {
        let mut sum = F(0);
        for (j, qj) in q_biv.iter().enumerate() {
            if i < qj.len() {
                sum = sum + qj[i] * y_pows[j];
            }
        }
        if sum != F(0) {
            return false;
        }
    }
    true
}
