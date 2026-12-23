//! Robust threshold release: Reed–Solomon decoding of the `ŝ` shares, `KeyValid`, `z` from the
//! shared randomness `r`, and attribution of every validator whose share disagrees.
//!
//! A stored key is `768 / ell_s` blocks, each a sharing of degree `f + ell_s - 1` with `ell_s`
//! coefficients of `ŝ` in its slots (`ell_s = 1`: plain Shamir with the secret at 0), followed by
//! [`Z_ELEMS`] sharings of degree `f` whose secrets are the uniform field elements `r`. Decoding
//! of the blocks tries, in this order: unique decoding (one error location for all blocks; if all
//! votes agree this is a single interpolation), then, for packed shares, list decoding of a random
//! combination of the blocks with `KeyValid` as the selector. Wrong votes are attributed only when
//! at least `2f` votes agree with the decoded polynomials: a wrong polynomial with the right slots
//! agrees with at most `f - 1` honest votes, so it never gathers `2f`.
//!
//! The released key is `dk = ByteEncode12(ŝ) || ek || H(ek) || z` with `z = `[`z_from_shared`]`(r)`.
//! `ek` determines `ŝ` (`KeyValid`) and says nothing about `z`, so nothing public tells a right `r`
//! from a wrong one. `r` is therefore accepted only when at least `2f + 1` votes lie on its decoded
//! polynomials: `f + 1` of them are honest, and `f + 1` points fix a polynomial of degree `f`. With
//! that rule `dk` is the same for everyone who releases, whatever the other votes are.
//!
//! **The release condition.** Among the `m` votes present let `a` be right (on the sharing fixed
//! at generation) and `e = m - a` wrong; at most `f` validators are corrupt, so `e <= f`.
//! - Unpacked: a key is released if and only if `a >= 2f + 1`.
//! - Packed: if and only if `a >= 2f + 1` and the list decoder reaches the right votes, which it
//!   does whenever every honest validator has voted ([`Params::with_widths`] admits no width for
//!   which it would not) and otherwise when `a` is within reach of a multiplicity up to
//!   [`MAX_MULTIPLICITY`] among the `m` votes (at the default widths for `n = 100` and
//!   `n = 2000`: always). A decoded block polynomial is taken only if `2f + 1` votes lie on it
//!   as well as its key being valid; a polynomial that is not, is passed over and the search
//!   goes on. With at most `f` wrong votes only the polynomials fixed at generation pass both
//!   tests (another one with the same slot values meets at most `f - 1` right votes and so
//!   `2f - 1` votes in all), so no vote can put a decoy in front of them.
//!
//! What is released is always the key fixed at generation; otherwise the result is an error that
//! names nobody. With `c` validators missing that is `c + e <= n - 2f - 1`: crashed, late and
//! corrupt validators together may number `f` at `n = 3f + 1`. A commit certificate has `n - f`
//! signers, which is never fewer than `2f + 1`, so a release needs no more voters than the
//! decision it follows.
//!
//! **Why a count, and not less.** A substituted `r` is not harmless. A valid ciphertext does not
//! depend on `z`, but stock decapsulation answers an invalid one with `J(z || c)`. Corrupt voters
//! who could steer the release to a `z` they fixed beforehand could post an invalid ciphertext
//! with a body sealed under that value and decide at release, after reading the slot, whether
//! the transaction exists; two parties that saw different sets of votes would also hold
//! different keys for one `ek`. Binding `r` to each vote instead (a salted hash of the share
//! posted before the coins, with a per-key fingerprint checked at its degree) would make wrong
//! shares of `r` detectable one by one, at 52 bytes per validator per key of public record. For
//! `r` alone it buys nothing: a voter can still be wrong in `ŝ`, and decoding `ŝ` against `e`
//! wrong votes needs as many votes as before. The same 52 bytes bind the whole share, and then
//! any `degree + 1` valid votes release and no decoder is needed. That is a different release
//! (anchors in place of decoding), which is not what is built here.
use crate::{
    Params,
    ext::Ext,
    field::{Buffer, F, Q, zeros},
    ring,
    sharing::{dot, interpolate, rs_decode_row_f, rs_locate_errors_ext, slot_points},
};
use std::collections::BTreeSet;
use subtle::{ConstantTimeEq, ConstantTimeLess};
use zeroize::{Zeroize, Zeroizing};

#[derive(Clone)]
pub struct Share {
    pub(crate) index: usize,
    pub(crate) data: Buffer,
}

/// The index and the length; never the share.
impl std::fmt::Debug for Share {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Share").field("index", &self.index).field("len", &self.data.len()).finish_non_exhaustive()
    }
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

    /// One value per block (768 unpacked) and per element of `r`, 12 bits each, little-endian pairs. The authenticated sender supplies the index.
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
    /// prove it, see `bft::InvalidShareEvidence`, over their RATIFYs).
    pub bad_validators: Vec<usize>,
    /// Number of votes that lie on the decoded polynomials.
    pub agreeing: usize,
}

/// Field elements of the shared randomness `r` behind `z`. With 34 the map [`z_from_shared`] is
/// within `2^-148` of uniform, and a release share keeps an even number of elements.
pub const Z_ELEMS: usize = 34;

/// `z` of a released key from the shared randomness `r`: the integer `sum r_i q^i`, reduced
/// modulo `2^256`, as 32 little-endian bytes.
///
/// No hash is involved. For `r` uniform in `[0, q)^k` the integer is uniform below `N = q^k`, and
/// a uniform value below `N` reduced modulo `2^256` is at statistical distance exactly
/// `b (2^256 - b) / (N 2^256)` from uniform, with `b = N mod 2^256`: below `2^-148` for `k = 34`
/// (`z_eps_34`; the cruder bound `2^256 / (4 N)` gives `2^-143.8`). An adversary that holds at
/// most `f` shares of `r` has no information about it, so `z` is uniform to it up to that distance.
pub fn z_from_shared(r: &[F]) -> [u8; 32] {
    // Horner in the ring of integers modulo 2^256 (four 64-bit limbs, least significant first).
    let mut acc = [0u64; 4];
    for x in r.iter().rev() {
        let mut carry = x.0 as u128;
        for limb in acc.iter_mut() {
            let v = *limb as u128 * Q as u128 + carry;
            *limb = v as u64;
            carry = v >> 64;
        }
    }
    let mut z = [0u8; 32];
    for (bytes, limb) in z.chunks_exact_mut(8).zip(acc) {
        bytes.copy_from_slice(&limb.to_le_bytes());
    }
    acc.zeroize();
    z
}

impl Params {
    pub fn parse_share(self, index: usize, bytes: &[u8]) -> Result<Share, ReleaseError> {
        if index >= self.n || bytes.len() != self.release_bytes() {
            return Err(ReleaseError::InvalidShare);
        }
        let mut data = zeros(self.share_len());
        if !ring::decode_canonical(bytes, &mut data) {
            return Err(ReleaseError::InvalidShare);
        }
        Ok(Share { index, data })
    }

    pub fn release(self, ek: &[u8; 1184], votes: &[Share]) -> Result<Zeroizing<[u8; 2400]>, ReleaseError> {
        Ok(self.release_attributed(ek, votes)?.dk)
    }

    /// Decode `ŝ` and `r` from `votes`, check `KeyValid`, compute `z`, and list the validators
    /// whose shares disagree.
    ///
    /// The blocks of `ŝ`: with `m` votes of which `e` are wrong, unique decoding succeeds if
    /// `2e <= m - degree - 1`. Packed shares are then list decoded, which succeeds if `e <= f` and
    /// the `m - e` right votes are within reach of a multiplicity up to [`MAX_MULTIPLICITY`]
    /// (`gs::gs_params`; a little more than `(m - e)^2 > m * degree`). With every honest validator
    /// voting that holds however the `f` corrupt ones divide into silent and wrong, at the
    /// multiplicity that `f` wrong votes among all `n` need or a smaller one, for every width
    /// `Params` admits.
    ///
    /// The rows of `r` have degree `f` and are decoded uniquely. The key is released only if at
    /// least `2f + 1` votes ([`Params::release_quorum`]) lie on every decoded polynomial, of `ŝ`
    /// and of `r`. Whenever that many votes are right, unique decoding of `r` finds them
    /// (`2 (m - a) <= m - f - 1` for `a >= 2f + 1` and `m <= 3f + 1`). So the votes of all honest
    /// validators always release, and fewer than `2f + 1` agreeing votes never do: the result is
    /// `Insufficient` below `2f + 1` votes and `Uncorrectable` otherwise, and names nobody.
    pub fn release_attributed(self, ek: &[u8; 1184], votes: &[Share]) -> Result<ReleaseReport, ReleaseError> {
        let k = self.threshold();
        if votes.len() < self.release_quorum() {
            return Err(ReleaseError::Insufficient);
        }
        let blocks = self.blocks();
        let mut seen = vec![false; self.n];
        let mut xs = Vec::with_capacity(votes.len());
        for v in votes {
            if v.index >= self.n || v.data.len() != self.share_len() || v.data.iter().any(|x| x.0 >= Q) {
                return Err(ReleaseError::InvalidShare);
            }
            if seen[v.index] {
                return Err(ReleaseError::Duplicate);
            }
            seen[v.index] = true;
            xs.push(F((v.index + 1) as u16));
        }
        let slots = slot_points(self.ell_s);
        let quorum = self.release_quorum();
        let key_valid = |s_hat: &[F]| validate_short_s_and_e(ek, &mut Zeroizing::new(s_hat.to_vec())).is_ok();
        let (s_hat, r, bad) = if self.ell_s == 1 {
            // Unpacked: `(ŝ, r)` is one vector shared at one degree, and it is decoded as one. A
            // vote that is wrong in any coordinate counts once, and the radius is that of the
            // votes present: the codeword `p` with `f + 2 e(p) < m`, if there is one.
            let cols: Vec<&[F]> = votes.iter().map(|v| &v.data[..]).collect();
            let (mut all, bad) = decode_columns(&xs, k, &slots, &cols, ek).ok_or(ReleaseError::Uncorrectable)?;
            let r = Zeroizing::new(all.split_off(blocks));
            (all, r, bad)
        } else {
            let cols: Vec<&[F]> = votes.iter().map(|v| &v.data[..blocks]).collect();
            // The blocks are taken from a decoding only if `2f + 1` votes lie on it and its key
            // is valid, whichever decoder found it. A unique decoding that fails either test
            // may be a wrong polynomial within the unique radius of the votes (the degree is
            // above f): look further.
            let (s_hat, mut bad) = match decode_columns(&xs, k, &slots, &cols, ek) {
                Some((s, bad)) if votes.len() - bad.len() >= quorum && key_valid(&s) => (s, bad),
                // A candidate on fewer than `2f + 1` votes could not be released: it is not looked for.
                _ => list_decode_columns(&xs, k - 1, &slots, &cols, votes.len().saturating_sub(self.f).max(k).max(quorum), quorum, &key_valid, ek).ok_or(ReleaseError::Uncorrectable)?,
            };
            // The rows of `r` have degree `f` and are decoded uniquely, by the same rule.
            let r_cols: Vec<&[F]> = votes.iter().map(|v| &v.data[blocks..]).collect();
            let (r, bad_r) = decode_columns(&xs, self.f + 1, &[F(0)], &r_cols, ek).ok_or(ReleaseError::Uncorrectable)?;
            bad.extend(bad_r);
            (s_hat, r, bad)
        };
        validate_short_s_and_e(ek, &mut Zeroizing::new(s_hat.to_vec()))?;
        // Nothing public binds `r`: a decoding stands only on `2f + 1` votes that lie on it.
        let agreeing = votes.len() - bad.len();
        if agreeing < self.release_quorum() {
            return Err(ReleaseError::Uncorrectable);
        }
        let mut dk = Zeroizing::new([0u8; 2400]);
        ring::encode(&s_hat, &mut dk[..1152]);
        dk[1152..2336].copy_from_slice(ek);
        dk[2336..2368].copy_from_slice(&libcrux_sha3::sha256(ek));
        let mut z = z_from_shared(&r);
        dk[2368..].copy_from_slice(&z);
        z.zeroize();
        let mut bad_validators: Vec<usize> = bad.into_iter().map(|i| votes[i].index).collect();
        bad_validators.sort_unstable();
        Ok(ReleaseReport { dk, bad_validators, agreeing })
    }
}

/// Robustly decode `rows` codewords of degree `< k` whose columns are `cols[i]` at point `xs[i]`,
/// within the unique decoding radius. Returns, row by row, the values at `targets`, and the
/// indices of disagreeing columns. Joint error location over a random `GF(3329^13)` combination
/// (weights hashed from `context` and all columns), then per-row verification on the agreeing set;
/// rows that disagree are decoded individually.
///
/// What is decoded is a secret when the columns are release votes, so it is returned in a buffer
/// that is wiped when dropped, and so is every intermediate copy of it here.
pub(crate) fn decode_columns(xs: &[F], k: usize, targets: &[F], cols: &[&[F]], context: &[u8]) -> Option<(Buffer, BTreeSet<usize>)> {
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
/// in the combination: it is in the agreeing set and is corrected there like any error, as long
/// as the hidden columns are at most half of what the set has beyond `d + 1`. Beyond that the
/// agreeing set does not decode, or decodes to other rows: if the hidden columns were chosen
/// to lie on rows of their own that also pass through enough right columns, those rows are
/// the nearest codeword of the set, and they are refused by `accept`.
///
/// **A pass that takes no candidate is repeated with fresh weights, up to [`DRAWS_PER_STAGE`]
/// times at each multiplicity, if some candidate of its list may have had the true rows hidden
/// in it**: a candidate whose agreeing set did not decode, or decoded to rows that some column
/// of the set is not on. (A candidate that is refused although every column of its agreeing
/// set lies on its rows hides nothing: true rows with the same combination would have all the
/// right columns in that set and on those rows, and would be those rows. It costs no draw.)
/// One wrong column hides with probability `1/3329`, and so do all of them together if their
/// voters chose them as multiples of one vector: per draw the true candidate is lost with
/// probability at most about `1/3329` against chosen votes (not the product over the columns).
/// At a multiplicity that reaches the right votes the true candidate is in every list, so a
/// pass that loses it is always repeated, and eight are lost in a row with probability about
/// `3329^-8`, whatever happened at the multiplicities before it. The weights are local, so no
/// voter can aim at them, and the outcome does not depend on them: `accept` (`KeyValid`)
/// admits one key.
///
/// **A candidate is taken only if at least `quorum` columns lie on its rows and `accept` holds
/// of its values; otherwise the search goes on**, with the next candidate of the list, the next
/// draw and the next multiplicity. The count is of the columns that lie on the decoded rows
/// (after the hidden ones are corrected), not of the agreement in the combination. At release
/// `quorum` is `2f + 1`: with at most `f` wrong columns, rows of degree `d = f + ell_s - 1` with
/// the right `ell_s` slot values that are not the true rows meet at most `f - 1` right columns,
/// so `2f - 1` columns in all. Hence what is returned is the true rows, and no candidate that
/// comes first in a list can end the search without them.
pub(crate) fn list_decode_columns(xs: &[F], d: usize, targets: &[F], cols: &[&[F]], floor: usize, quorum: usize, accept: &dyn Fn(&[F]) -> bool, context: &[u8]) -> Option<(Buffer, BTreeSet<usize>)> {
    let rows = cols.first()?.len();
    list_decode_columns_drawing(xs, d, targets, cols, floor, quorum, accept, context, &mut || crate::sharing::random(rows).to_vec())
}

/// Draws of weights at one multiplicity of [`list_decode_columns`], while a candidate of the
/// list does not decode.
pub const DRAWS_PER_STAGE: usize = 8;

/// [`list_decode_columns`] with the weights of each draw taken from `draw` (the decoder draws
/// them itself; a test hands it the draws it wants to see decoded).
#[allow(clippy::too_many_arguments)]
pub(crate) fn list_decode_columns_drawing(xs: &[F], d: usize, targets: &[F], cols: &[&[F]], floor: usize, quorum: usize, accept: &dyn Fn(&[F]) -> bool, context: &[u8], draw: &mut dyn FnMut() -> Vec<F>) -> Option<(Buffer, BTreeSet<usize>)> {
    cols.first()?;
    let m = xs.len();
    let mut reached = m + 1;
    for s in 1..=MAX_MULTIPLICITY {
        let Some(min_agree) = crate::gs::smallest_agreement(m, d, floor.max(d + 1), s).filter(|a| *a < reached) else { continue };
        reached = min_agree;
        let mut draws = 0;
        loop {
            draws += 1;
            let weights = Zeroizing::new(draw());
            let combined: Vec<F> = cols.iter().map(|c| dot(c, &weights)).collect();
            let agreement = |cand: &[F]| -> Vec<usize> { (0..m).filter(|&i| cand[i] == combined[i]).collect() };
            let mut candidates: Vec<Vec<usize>> = crate::gs::list_decode(xs, d, min_agree, &combined, s).iter().map(|c| agreement(c)).collect();
            candidates.sort_by_key(|agree| std::cmp::Reverse(agree.len()));
            let mut passed_over = false;
            for agree in &candidates {
                match decode_agreeing(xs, d, targets, cols, agree, context) {
                    Some((out, good)) if good.len() >= quorum && accept(&out) => return Some((out, (0..m).filter(|i| !good.contains(i)).collect())),
                    // Refused, and nothing is hidden in it: every column of its agreeing set is
                    // on the rows decoded from that set.
                    Some((_, good)) if good.len() == agree.len() => {}
                    // Not decoded, or decoded to rows that some column of the set is off:
                    // either can be the true candidate with wrong columns hidden in it.
                    _ => passed_over = true,
                }
            }
            if !passed_over || draws >= DRAWS_PER_STAGE {
                break;
            }
        }
    }
    None
}
/// The rows that the columns `agree` lie on, decoded within the unique radius among those columns
/// alone, and which of them are on those rows.
pub(crate) fn decode_agreeing(xs: &[F], d: usize, targets: &[F], cols: &[&[F]], agree: &[usize], context: &[u8]) -> Option<(Buffer, BTreeSet<usize>)> {
    let sub_xs: Vec<F> = agree.iter().map(|&i| xs[i]).collect();
    let sub_cols: Vec<&[F]> = agree.iter().map(|&i| cols[i]).collect();
    let (out, hidden) = decode_columns(&sub_xs, d + 1, targets, &sub_cols, context)?;
    Some((out, agree.iter().enumerate().filter(|(pos, _)| !hidden.contains(pos)).map(|(_, &i)| i).collect()))
}

/// `KeyValid` on a serialized `(ek, dk)`: embedded `ek`, `H(ek)`, canonical `ŝ`, `s, e in [-2, 2]`.
/// It says nothing about `z`: no public value determines it (see the module documentation).
pub fn validate_dk_against_ek(ek: &[u8; 1184], dk: &[u8; 2400]) -> Result<(), ReleaseError> {
    if !bool::from(dk[1152..2336].ct_eq(ek)) {
        return Err(ReleaseError::InvalidKey);
    }
    if !bool::from(dk[2336..2368].ct_eq(&libcrux_sha3::sha256(ek))) {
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
    // Every coefficient of `s` and of `e` is looked at, whatever the others are.
    let mut out_of_range = subtle::Choice::from(0);
    for v in s.iter().chain(neg_e.iter()) {
        out_of_range |= not_small(*v);
    }
    if bool::from(out_of_range) {
        return Err(ReleaseError::InvalidKey);
    }
    Ok(())
}

/// Is `v` outside `[-2, 2]`, the range of a coefficient of `s` or `e`? That is `3 <= v <= q - 3`,
/// or `v - 3 < q - 5` without sign. No branch on `v`.
pub(crate) fn not_small(v: F) -> subtle::Choice {
    v.0.wrapping_sub(3).ct_lt(&(Q - 5))
}
