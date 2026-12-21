//! Robust threshold release: Reed–Solomon decoding of the `ŝ` shares, `KeyValid`, derived `z`,
//! and attribution of every validator whose share disagrees with the decoded key.
//!
//! `z` is never shared. The released key is `dk = ByteEncode12(ŝ) || ek || H(ek) || z` with
//! `z = SHAKE256("pqtr/mpc/v2/z" || ek || ByteEncode12(ŝ))[..32]`. Because `ek` determines `ŝ` uniquely
//! (`KeyValid`), `dk` is a function of `ek` and nothing an adversary submits at release can change it.
use crate::{
    Params,
    ext::Ext,
    field::{Buffer, F, Q, zeros},
    ring,
    sharing::{dot, interpolate, rs_decode_row_f, rs_locate_errors_ext},
};
use pqtr_core::shake256;
use std::collections::BTreeSet;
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

    pub fn from_raw(index: usize, data: Vec<F>) -> Self {
        Self { index, data: Zeroizing::new(data) }
    }

    pub fn fields(&self) -> &[F] {
        &self.data
    }

    /// 768 coefficients, 12 bits each, little-endian pairs. The authenticated sender supplies the index.
    pub fn payload(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(vec![0; (12 * self.data.len()).div_ceil(8)]);
        ring::encode(&self.data, &mut out);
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
}

pub struct ReleaseReport {
    pub dk: Zeroizing<[u8; 2400]>,
    /// Validators whose shares disagree with the decoded key (slashable: their signed votes plus `ek`
    /// prove it, see `bft::InvalidShareEvidence`).
    pub bad_validators: Vec<usize>,
}

/// `z` for a released key.
pub fn derive_z(ek: &[u8; 1184], s_hat_bytes: &[u8]) -> [u8; 32] {
    let mut z = [0u8; 32];
    shake256(&[b"pqtr/mpc/v2/z", ek, s_hat_bytes], &mut z);
    z
}

impl Params {
    pub fn parse_share(self, index: usize, bytes: &[u8]) -> Result<Share, ReleaseError> {
        if index >= self.n || bytes.len() != self.release_bytes() {
            return Err(ReleaseError::InvalidShare);
        }
        let mut data = zeros(768);
        if !ring::decode_canonical(bytes, &mut data) {
            return Err(ReleaseError::InvalidShare);
        }
        Ok(Share { index, data })
    }

    pub fn release(self, ek: &[u8; 1184], votes: &[Share]) -> Result<Zeroizing<[u8; 2400]>, ReleaseError> {
        Ok(self.release_attributed(ek, votes)?.dk)
    }

    /// Decode `ŝ` from `votes` (unique Reed–Solomon decoding, radius `floor((m - f - 1) / 2)` for `m`
    /// votes; with every honest validator voting this covers all `f` corrupt ones), check `KeyValid`,
    /// derive `z`, and list the validators whose shares disagree.
    pub fn release_attributed(self, ek: &[u8; 1184], votes: &[Share]) -> Result<ReleaseReport, ReleaseError> {
        let k = self.threshold();
        if votes.len() < k {
            return Err(ReleaseError::Insufficient);
        }
        let mut seen = vec![false; self.n];
        let mut xs = Vec::with_capacity(votes.len());
        for v in votes {
            if v.index >= self.n || v.data.len() != 768 || v.data.iter().any(|x| x.0 >= Q) {
                return Err(ReleaseError::InvalidShare);
            }
            if seen[v.index] {
                return Err(ReleaseError::Duplicate);
            }
            seen[v.index] = true;
            xs.push(F((v.index + 1) as u16));
        }
        let cols: Vec<&[F]> = votes.iter().map(|v| &v.data[..]).collect();
        let (s_hat, bad) = decode_columns(&xs, k, &cols, ek).ok_or(ReleaseError::Uncorrectable)?;
        let mut s_check = Zeroizing::new(s_hat.clone());
        validate_short_s_and_e(ek, &mut s_check)?;
        let mut dk = Zeroizing::new([0u8; 2400]);
        ring::encode(&s_hat, &mut dk[..1152]);
        dk[1152..2336].copy_from_slice(ek);
        dk[2336..2368].copy_from_slice(&libcrux_sha3::sha256(ek));
        let z = derive_z(ek, &dk[..1152]);
        dk[2368..].copy_from_slice(&z);
        let mut bad_validators: Vec<usize> = bad.into_iter().map(|i| votes[i].index).collect();
        bad_validators.sort_unstable();
        Ok(ReleaseReport { dk, bad_validators })
    }
}

/// Robustly decode the values at 0 of `rows` degree-`< k` codewords whose columns are `cols[i]` at
/// point `xs[i]`. Joint error location over a random `GF(3329^11)` combination (weights hashed from
/// `context` and all columns), then per-row verification on the agreeing set; rows that disagree are
/// decoded individually. Returns the values and the indices of disagreeing columns.
pub(crate) fn decode_columns(xs: &[F], k: usize, cols: &[&[F]], context: &[u8]) -> Option<(Vec<F>, BTreeSet<usize>)> {
    let rows = cols.first()?.len();
    if xs.len() < k || cols.iter().any(|c| c.len() != rows) {
        return None;
    }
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
        let mut targets = vec![F(0)];
        targets.extend_from_slice(xs);
        let m = interpolate(&basis, &targets);
        let mut out = vec![F(0); rows];
        let mut bad = BTreeSet::new();
        for (r, o) in out.iter_mut().enumerate() {
            let by: Vec<F> = good[..k].iter().map(|&i| cols[i][r]).collect();
            for (j, c) in m.chunks_exact(k).enumerate() {
                let v = dot(c, &by);
                if j == 0 {
                    *o = v;
                } else if v != cols[j - 1][r] {
                    bad.insert(j - 1);
                }
            }
        }
        if bad.iter().all(|i| located.contains(i)) && 2 * bad.len() + k <= xs.len() {
            return Some((out, bad));
        }
    }
    // Slow path: decode every row on its own (unique radius) and take the union of disagreements.
    let mut out = vec![F(0); rows];
    let mut bad = BTreeSet::new();
    for (r, o) in out.iter_mut().enumerate() {
        let ys: Vec<F> = cols.iter().map(|c| c[r]).collect();
        let (vals, b) = rs_decode_row_f(xs, k, &[F(0)], &ys)?;
        *o = vals[0];
        bad.extend(b);
    }
    Some((out, bad))
}

/// Full `KeyValid` on a serialized `(ek, dk)`: embedded `ek`, `H(ek)`, canonical `ŝ`, `s, e in [-2, 2]`,
/// and `z` equal to the derived value.
pub fn validate_dk_against_ek(ek: &[u8; 1184], dk: &[u8; 2400]) -> Result<(), ReleaseError> {
    if !bool::from(dk[1152..2336].ct_eq(ek)) {
        return Err(ReleaseError::InvalidKey);
    }
    if !bool::from(dk[2336..2368].ct_eq(&libcrux_sha3::sha256(ek))) {
        return Err(ReleaseError::InvalidKey);
    }
    if !bool::from(dk[2368..].ct_eq(&derive_z(ek, &dk[..1152]))) {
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
    for (v, x) in neg_e.iter_mut().zip(ek[..1152].chunks_exact(3).flat_map(ring::unpack)) {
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
