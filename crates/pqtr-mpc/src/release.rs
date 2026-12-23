//! Release by anchors: every vote is checked by itself, and any `degree + 1` valid votes are
//! interpolated.
//!
//! A stored key is `768 / ell_s` blocks, each a sharing of degree `f + ell_s - 1` with `ell_s`
//! coefficients of `ŝ` in its slots (`ell_s = 1`: plain Shamir with the secret at 0), followed by
//! [`Z_ELEMS`] sharings of degree `f` whose secrets are the uniform field elements `r`. Every
//! validator's share of a key was anchored in the session that made it ([`crate::anchor`]): a
//! salted leaf of the share and a mask share under a root committed before the session's check
//! coin, and a fingerprint `⟨ρ, share⟩ + mask` posted after it, the fingerprints of all
//! validators lying on one polynomial of the stored degree.
//!
//! **A vote** is the share with its opening (mask share, salt, path). It is valid if it opens
//! the leaf under its validator's root and has its validator's fingerprint
//! ([`crate::anchor::KeyAnchor::admits`]). A valid vote carries the share fixed at generation,
//! whenever its validator was corrupted, except with probability `3329^-13` per validator and
//! key (and a hash collision): see the module documentation of [`crate::anchor`].
//!
//! **The release.** The valid votes are sorted by validator; the first `degree + 1` of them are
//! interpolated, at the slots for the blocks and at 0 for the rows of `r` (degree `f`, below the
//! stored degree, so the same votes fix them). `KeyValid` is checked; under the anchors it holds,
//! and its failure would mean a broken binding, not a vote to look past. The released key is
//! `dk = ByteEncode12(ŝ) || ek || H(ek) || z` with `z = `[`z_from_shared`]`(r)`.
//!
//! **The release condition.** With `c` validators missing and `e` voting wrong, a key is
//! released if and only if `n - c - e >= degree + 1`, that is `c + e <= n - degree - 1`: `2f` of
//! `3f + 1` unpacked (66 of 100), `n - f - ell_s` packed (59 of 100 at the default stored width
//! 8, 1,206 of 2,000 at 128). Wrong votes cost nothing: they are not valid, so they are not
//! used. What is released is always the key fixed at generation, and it is the same 2,400 bytes
//! for every releaser, whichever valid votes it holds, because every valid vote is on the
//! generated sharing. Fewer than `degree + 1` valid votes give `Insufficient` and name nobody;
//! a vote that is not valid names its signer, by itself ([`crate::bft::InvalidShareEvidence`]).
//!
//! **What this replaces.** Before anchors nothing public bound the rows of `r` behind `z`, so a
//! release needed `2f + 1` votes on its decoded polynomials (`f + 1` of them honest fix a row of
//! degree `f`), and packed blocks, of degree above `f`, needed a list decoder. Both went with the
//! anchors: a substituted `r` is no longer possible (a vote with another `r` is not valid), and
//! nothing needs decoding.
use crate::{
    Params,
    anchor::{KeyAnchor, Opening},
    field::{Buffer, F, Q, zeros},
    ring,
    sharing::{dot, interpolate, slot_points},
};
use subtle::{ConstantTimeEq, ConstantTimeLess};
use zeroize::{Zeroize, Zeroizing};

/// One validator's stored share of one key, with what opens its anchor: what it keeps, and what
/// its release vote carries.
#[derive(Clone)]
pub struct Share {
    pub(crate) index: usize,
    pub(crate) data: Buffer,
    pub(crate) opening: Opening,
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

    pub fn new(index: usize, data: Vec<F>, opening: Opening) -> Self {
        Self { index, data: Zeroizing::new(data), opening }
    }

    pub fn fields(&self) -> &[F] {
        &self.data
    }

    pub fn opening(&self) -> &Opening {
        &self.opening
    }

    /// The same share with other values (a test's wrong vote keeps the opening it lies about).
    pub fn with_fields(&self, data: Vec<F>) -> Self {
        Self { index: self.index, data: Zeroizing::new(data), opening: self.opening.clone() }
    }

    /// The vote's bytes: one value per block (768 unpacked) and per element of `r`, 12 bits
    /// each, little-endian pairs; then the opening ([`Opening::encode`]). The authenticated
    /// sender supplies the index.
    pub fn payload(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(vec![0; (12 * self.data.len()).div_ceil(8)]);
        ring::encode(&self.data, &mut out);
        out.extend_from_slice(&self.opening.encode());
        out
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReleaseError {
    /// Fewer than `degree + 1` valid votes.
    Insufficient,
    /// The bytes of a vote are not a share and an opening.
    InvalidShare,
    /// Two votes of one validator.
    Duplicate,
    /// The interpolated `ŝ` fails `KeyValid` (only if a binding failed).
    InvalidKey,
}

pub struct ReleaseReport {
    pub dk: Zeroizing<[u8; 2400]>,
    /// Validators whose votes are not valid: each such vote is evidence by itself (see
    /// `bft::InvalidShareEvidence`).
    pub bad_validators: Vec<usize>,
    /// Number of valid votes.
    pub valid: usize,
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
    /// A vote of validator `index` from its bytes ([`Share::payload`]).
    pub fn parse_share(self, index: usize, bytes: &[u8]) -> Result<Share, ReleaseError> {
        if index >= self.n || bytes.len() < self.release_bytes() {
            return Err(ReleaseError::InvalidShare);
        }
        let (values, opening) = bytes.split_at(self.release_bytes());
        let mut data = zeros(self.share_len());
        if !ring::decode_canonical(values, &mut data) {
            return Err(ReleaseError::InvalidShare);
        }
        let opening = Opening::decode(opening).ok_or(ReleaseError::InvalidShare)?;
        Ok(Share { index, data, opening })
    }

    pub fn release(self, ek: &[u8; 1184], anchor: &KeyAnchor, votes: &[Share]) -> Result<Zeroizing<[u8; 2400]>, ReleaseError> {
        Ok(self.release_attributed(ek, anchor, votes)?.dk)
    }

    /// Check every vote against `anchor`, interpolate the first `degree + 1` valid ones (by
    /// validator), check `KeyValid`, compute `z`, and list the validators whose votes are not
    /// valid. See the module documentation for the condition and why it is the whole condition.
    pub fn release_attributed(self, ek: &[u8; 1184], anchor: &KeyAnchor, votes: &[Share]) -> Result<ReleaseReport, ReleaseError> {
        let mut seen = vec![false; self.n];
        for v in votes {
            if v.index >= self.n {
                return Err(ReleaseError::InvalidShare);
            }
            if seen[v.index] {
                return Err(ReleaseError::Duplicate);
            }
            seen[v.index] = true;
        }
        let well_formed = |v: &Share| v.data.len() == self.share_len() && v.data.iter().all(|x| x.0 < Q);
        let mut valid: Vec<&Share> = Vec::with_capacity(votes.len());
        let mut bad_validators = Vec::new();
        for v in votes {
            if well_formed(v) && anchor.admits(v.index, &v.data, &v.opening) {
                valid.push(v);
            } else {
                bad_validators.push(v.index);
            }
        }
        bad_validators.sort_unstable();
        let k = self.threshold();
        if valid.len() < k {
            return Err(ReleaseError::Insufficient);
        }
        valid.sort_unstable_by_key(|v| v.index);
        let basis = &valid[..k];
        let xs: Vec<F> = basis.iter().map(|v| F((v.index + 1) as u16)).collect();
        let slots = slot_points(self.ell_s);
        let mut targets = slots.clone();
        targets.push(F(0));
        // Row `t` of `weights` gives a polynomial's value at `targets[t]` from its values at `xs`.
        let weights = interpolate(&xs, &targets);
        let at_slot = |t: usize| &weights[t * k..(t + 1) * k];
        let at_zero = &weights[self.ell_s * k..];
        let mut column = Zeroizing::new(vec![F(0); k]);
        let mut s_hat = zeros(768);
        for block in 0..self.blocks() {
            column.iter_mut().zip(basis).for_each(|(c, v)| *c = v.data[block]);
            for u in 0..self.ell_s {
                s_hat[block * self.ell_s + u] = dot(at_slot(u), &column);
            }
        }
        let mut r = zeros(Z_ELEMS);
        for (i, ri) in r.iter_mut().enumerate() {
            column.iter_mut().zip(basis).for_each(|(c, v)| *c = v.data[self.blocks() + i]);
            *ri = dot(at_zero, &column);
        }
        validate_short_s_and_e(ek, &mut Zeroizing::new(s_hat.to_vec()))?;
        let mut dk = Zeroizing::new([0u8; 2400]);
        ring::encode(&s_hat, &mut dk[..1152]);
        dk[1152..2336].copy_from_slice(ek);
        dk[2336..2368].copy_from_slice(&libcrux_sha3::sha256(ek));
        let mut z = z_from_shared(&r);
        dk[2368..].copy_from_slice(&z);
        z.zeroize();
        Ok(ReleaseReport { dk, bad_validators, valid: valid.len() })
    }
}

/// `KeyValid` on a serialized `(ek, dk)`: embedded `ek`, `H(ek)`, canonical `ŝ`, `s, e in [-2, 2]`.
/// It says nothing about `z`: `ek` does not determine it; the anchors of the votes do.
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
