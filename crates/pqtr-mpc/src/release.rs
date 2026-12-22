//! Robust threshold release: Reed–Solomon decoding of the `ŝ` shares, `KeyValid`, derived `z`,
//! and attribution of every validator whose share disagrees with the decoded key.
//!
//! A stored key is `768 / ell_s` blocks, each a sharing of degree `f + ell_s - 1` with `ell_s`
//! coefficients of `ŝ` in its slots (`ell_s = 1`: plain Shamir with the secret at 0). Decoding
//! tries, in this order: unique decoding (one error location for all blocks; if all votes agree
//! this is a single interpolation), then, for packed shares, list decoding of a random combination
//! of the blocks with `KeyValid` as the selector. Wrong votes are attributed only when at least
//! `2f` votes agree with the decoded polynomials: a wrong polynomial with the right slots agrees
//! with at most `f - 1` honest votes, so it never gathers `2f`.
//!
//! `z` is never shared. The released key is `dk = ByteEncode12(ŝ) || ek || H(ek) || z` with
//! `z = SHAKE256("pqtr/mpc/v2/z" || ek || ByteEncode12(ŝ))[..32]`. Because `ek` determines `ŝ` uniquely
//! (`KeyValid`), `dk` is a function of `ek` and nothing an adversary submits at release can change it.
use crate::{
    Params,
    ext::Ext,
    field::{Buffer, F, Q, zeros},
    ring,
    sharing::{dot, interpolate, rs_decode_row_f, rs_locate_errors_ext, slot_points},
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

    /// One value per block (768 unpacked), 12 bits each, little-endian pairs. The authenticated sender supplies the index.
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
    /// prove it, see `bft::InvalidShareEvidence`). Empty unless at least `2f` votes agree.
    pub bad_validators: Vec<usize>,
    /// Number of votes that lie on the decoded polynomials.
    pub agreeing: usize,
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
        let mut data = zeros(self.blocks());
        if !ring::decode_canonical(bytes, &mut data) {
            return Err(ReleaseError::InvalidShare);
        }
        Ok(Share { index, data })
    }

    pub fn release(self, ek: &[u8; 1184], votes: &[Share]) -> Result<Zeroizing<[u8; 2400]>, ReleaseError> {
        Ok(self.release_attributed(ek, votes)?.dk)
    }

    /// Decode `ŝ` from `votes`, check `KeyValid`, derive `z`, and list the validators whose shares
    /// disagree.
    ///
    /// With `m` votes of which `e` are wrong: unique decoding succeeds if `2e <= m - degree - 1`.
    /// Packed shares are then list decoded, which succeeds if `e <= f` and the `m - e` right votes
    /// are within reach of a multiplicity up to [`MAX_MULTIPLICITY`] (`gs::gs_params`; a little
    /// more than `(m - e)^2 > m * degree`). With every honest validator voting that holds however
    /// the `f` corrupt ones divide into silent and wrong, at the multiplicity that `f` wrong votes
    /// among all `n` need or a smaller one, for every width `Params` admits. With honest votes
    /// missing it may fail (`Uncorrectable`), and it then names nobody.
    /// `bad_validators` is empty unless at least `2f` votes agree with the decoded polynomials.
    pub fn release_attributed(self, ek: &[u8; 1184], votes: &[Share]) -> Result<ReleaseReport, ReleaseError> {
        let k = self.threshold();
        if votes.len() < k {
            return Err(ReleaseError::Insufficient);
        }
        let mut seen = vec![false; self.n];
        let mut xs = Vec::with_capacity(votes.len());
        for v in votes {
            if v.index >= self.n || v.data.len() != self.blocks() || v.data.iter().any(|x| x.0 >= Q) {
                return Err(ReleaseError::InvalidShare);
            }
            if seen[v.index] {
                return Err(ReleaseError::Duplicate);
            }
            seen[v.index] = true;
            xs.push(F((v.index + 1) as u16));
        }
        let cols: Vec<&[F]> = votes.iter().map(|v| &v.data[..]).collect();
        let slots = slot_points(self.ell_s);
        let key_valid = |s_hat: &[F]| validate_short_s_and_e(ek, &mut s_hat.to_vec()).is_ok();
        let (s_hat, bad) = match decode_columns(&xs, k, &slots, &cols, ek) {
            // A unique decoding whose key is not valid may be a wrong polynomial within the unique
            // radius of the votes (possible once packing puts the degree above f): look further.
            Some((s, bad)) if key_valid(&s) || self.ell_s == 1 => (s, bad),
            _ if self.ell_s == 1 => return Err(ReleaseError::Uncorrectable),
            _ => list_decode_columns(&xs, k - 1, &slots, &cols, votes.len().saturating_sub(self.f).max(k), &key_valid, ek).ok_or(ReleaseError::Uncorrectable)?,
        };
        validate_short_s_and_e(ek, &mut Zeroizing::new(s_hat.clone()))?;
        let mut dk = Zeroizing::new([0u8; 2400]);
        ring::encode(&s_hat, &mut dk[..1152]);
        dk[1152..2336].copy_from_slice(ek);
        dk[2336..2368].copy_from_slice(&libcrux_sha3::sha256(ek));
        let z = derive_z(ek, &dk[..1152]);
        dk[2368..].copy_from_slice(&z);
        let agreeing = votes.len() - bad.len();
        let mut bad_validators: Vec<usize> = if agreeing >= 2 * self.f { bad.into_iter().map(|i| votes[i].index).collect() } else { Vec::new() };
        bad_validators.sort_unstable();
        Ok(ReleaseReport { dk, bad_validators, agreeing })
    }
}

/// Robustly decode `rows` codewords of degree `< k` whose columns are `cols[i]` at point `xs[i]`,
/// within the unique decoding radius. Returns, row by row, the values at `targets`, and the
/// indices of disagreeing columns. Joint error location over a random `GF(3329^13)` combination
/// (weights hashed from `context` and all columns), then per-row verification on the agreeing set;
/// rows that disagree are decoded individually.
pub(crate) fn decode_columns(xs: &[F], k: usize, targets: &[F], cols: &[&[F]], context: &[u8]) -> Option<(Vec<F>, BTreeSet<usize>)> {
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
        let mut out = vec![F(0); rows * nt];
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
    let mut out = Vec::with_capacity(rows * nt);
    let mut bad = BTreeSet::new();
    for r in 0..rows {
        let ys: Vec<F> = cols.iter().map(|c| c[r]).collect();
        let (vals, b) = rs_decode_row_f(xs, k, targets, &ys)?;
        out.extend(vals);
        bad.extend(b);
    }
    Some((out, bad))
}

/// The largest multiplicity the list decoder goes to. `Params::with_widths` admits a stored width
/// only if `f` wrong votes among all `n` are decodable within it (the default widths need 4 at
/// most). The work of one decoding grows with the fourth power of the multiplicity.
pub const MAX_MULTIPLICITY: usize = 24;

/// Decode beyond the unique radius: find the codewords of degree `<= d` that agree with enough
/// columns on every row and whose values at `targets` satisfy `accept`.
///
/// How many columns are wrong is not known, so the decoder does not ask for one fixed agreement.
/// It goes through the multiplicities `1, 2, ..`, [`MAX_MULTIPLICITY`] at most, and at each asks
/// for the smallest agreement that multiplicity can decode among the columns present (never less
/// than `floor`). The true codeword is found at the first multiplicity whose agreement the right
/// columns reach, so few wrong columns cost little, and a call fails only if the right columns are
/// fewer than the smallest agreement the last multiplicity decodes (about `sqrt(m d)`).
///
/// At each step one combination of the rows, with weights drawn here by the decoder, is list
/// decoded (Guruswami–Sudan). A candidate gives a set of agreeing columns, and the rows are decoded
/// from those columns alone, within their unique radius. That matters when a wrong column hides
/// in the combination (probability `1/3329` each): it is in the agreeing set and is corrected
/// there like any error, as long as the hidden columns are at most half of what the set has
/// beyond `d + 1`. Beyond that the candidate does not decode and fresh weights are drawn (eight
/// draws per call at most). The weights are local, so no voter can aim at them, and the outcome
/// does not depend on them: `accept` (`KeyValid`) admits one key.
pub(crate) fn list_decode_columns(xs: &[F], d: usize, targets: &[F], cols: &[&[F]], floor: usize, accept: &dyn Fn(&[F]) -> bool, context: &[u8]) -> Option<(Vec<F>, BTreeSet<usize>)> {
    let rows = cols.first()?.len();
    let m = xs.len();
    let (mut reached, mut draws) = (m + 1, 0);
    for s in 1..=MAX_MULTIPLICITY {
        let Some(min_agree) = crate::gs::smallest_agreement(m, d, floor.max(d + 1), s).filter(|a| *a < reached) else { continue };
        reached = min_agree;
        loop {
            draws += 1;
            let weights = crate::sharing::random(rows);
            let combined: Vec<F> = cols.iter().map(|c| dot(c, &weights)).collect();
            let agreement = |cand: &[F]| -> Vec<usize> { (0..m).filter(|&i| cand[i] == combined[i]).collect() };
            let mut candidates: Vec<Vec<usize>> = crate::gs::list_decode(xs, d, min_agree, &combined, s).iter().map(|c| agreement(c)).collect();
            candidates.sort_by_key(|agree| std::cmp::Reverse(agree.len()));
            let mut undecoded = false;
            for agree in &candidates {
                match decode_agreeing(xs, d, targets, cols, agree, context) {
                    Some((out, good)) if accept(&out) => return Some((out, (0..m).filter(|i| !good.contains(i)).collect())),
                    Some(_) => {}
                    None => undecoded = true,
                }
            }
            if !undecoded || draws >= 8 {
                break;
            }
        }
    }
    None
}
/// The rows that the columns `agree` lie on, decoded within the unique radius among those columns
/// alone, and which of them are on those rows.
pub(crate) fn decode_agreeing(xs: &[F], d: usize, targets: &[F], cols: &[&[F]], agree: &[usize], context: &[u8]) -> Option<(Vec<F>, BTreeSet<usize>)> {
    let sub_xs: Vec<F> = agree.iter().map(|&i| xs[i]).collect();
    let sub_cols: Vec<&[F]> = agree.iter().map(|&i| cols[i]).collect();
    let (out, hidden) = decode_columns(&sub_xs, d + 1, targets, &sub_cols, context)?;
    Some((out, agree.iter().enumerate().filter(|(pos, _)| !hidden.contains(pos)).map(|(_, &i)| i).collect()))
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
