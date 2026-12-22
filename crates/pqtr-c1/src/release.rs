//! Post-decision messages and their certificates (spec §7-§9): `PreMsg` (ω), the W-certificate,
//! `RelMsg` (ζ), and the robust, attributable combiner.
//!
//! Every certificate is the same object: at least `2f + 1` signed values from distinct
//! validators that lie on one polynomial of degree `<= f`. A signed value off that polynomial is
//! evidence against its signer ([`OffPolynomial`]).

use crate::ibe::{self, C1Error, IdentityKey, Mpk};
use crate::msg::{Hasher, Roster, Signable, Signed};
use crate::pack::pack_bits;
use crate::params::{Mechanism, Setup};
use crate::ring::{Poly, RingCtx};
use crate::shamir::{DecodeError, ShamirCtx};
use pqtr_core::Hash;
use std::sync::Arc;
use zeroize::Zeroize;

/// `id_h = (chain_id, epoch, h, X)` (spec §6).
pub fn identity(setup: &Setup, height: u64, outcome: &Hash) -> Vec<u8> {
    let mut id = Vec::with_capacity(8 + 24 + 32);
    id.extend_from_slice(b"c1v2/id:");
    id.extend_from_slice(&setup.chain_id.to_le_bytes());
    id.extend_from_slice(&setup.epoch.to_le_bytes());
    id.extend_from_slice(&height.to_le_bytes());
    id.extend_from_slice(outcome);
    id
}

/// The identity of a slot-bound pool: a public function of the height alone, known when the
/// pool is dealt (IMPLEMENTATION_NOTES §slot-bound).
pub fn slot_identity(setup: &Setup, height: u64) -> Vec<u8> {
    let mut id = Vec::with_capacity(10 + 24);
    id.extend_from_slice(b"c1v2/slot:");
    id.extend_from_slice(&setup.chain_id.to_le_bytes());
    id.extend_from_slice(&setup.epoch.to_le_bytes());
    id.extend_from_slice(&height.to_le_bytes());
    id
}

/// One validator's share of a pool: `([p0]_i, [p1]_i, [p3]_i)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PoolShare {
    pub p0: Poly,
    pub p1: Poly,
    pub p3: Poly,
}

impl Drop for PoolShare {
    fn drop(&mut self) {
        self.p0.zeroize();
        self.p1.zeroize();
        self.p3.zeroize();
    }
}

/// Status of a pool at one validator (spec §5 step 4, §7, §8).
#[derive(Debug, PartialEq, Eq)]
pub enum PoolState {
    Unused(PoolShare),
    /// Bound to one identity; ω has been sent for it.
    Locked {
        id: Vec<u8>,
        share: PoolShare,
    },
    /// ζ has been sent and the share erased.
    Consumed {
        id: Vec<u8>,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PoolError {
    NoPool,
    /// The pool is bound to another identity.
    LockedToOther,
    Consumed,
    /// This validator has sent as many ζ under the current master key as the parameter set
    /// budgets for (theorem.md C4). It sends no more until the key is replaced.
    BudgetExhausted,
    /// This validator has no master public key or no long-term share: its DKG ended in an
    /// error. It keeps the pool and sends no ζ.
    NoMasterKey,
}

/// What the chain records about a finished Prep session: the pool and its qualified dealers.
/// It is a function of the session's transcript ([`crate::dealing::judge_dealer`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PoolRecord {
    pub pool: u64,
    /// Sorted.
    pub qualified: Vec<usize>,
}

impl PoolRecord {
    pub fn digest(&self, setup: &Setup) -> Hash {
        let q: Vec<u64> = self.qualified.iter().map(|&j| j as u64).collect();
        Hasher::new(b"c1v2/pool-record")
            .u64(setup.chain_id)
            .u64(setup.epoch)
            .u64(self.pool)
            .u64s(&q)
            .finish()
    }
}

/// `PreMsg = Sign_i(h, pool, id_h, digest(DC_h), omega_i)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PreMsg {
    pub height: u64,
    pub pool: u64,
    pub id: Vec<u8>,
    /// Digest of the sender's own decision certificate (zero for a slot-bound pool, whose ω is
    /// sent before the decision).
    pub dc_digest: Hash,
    /// Digest of the [`PoolRecord`] the sender's share was aggregated under. Values computed
    /// under different records are points of different polynomials and are never compared.
    pub pool_rec: Hash,
    pub omega: Poly,
}

impl Signable for PreMsg {
    const CTX: &'static [u8] = b"c1v2/pre";
    fn body_digest(&self) -> Hash {
        Hasher::new(Self::CTX)
            .u64(self.height)
            .u64(self.pool)
            .bytes(&self.id)
            .hash(&self.dc_digest)
            .hash(&self.pool_rec)
            .u64s(&self.omega.0)
            .finish()
    }
}

/// `EchoMsg = Sign_i(h, pool, id_h, digest(w))`: the signer has verified a W-certificate for
/// `(h, id_h)` on this pool whose value has this [`w_digest`]. An honest validator signs one per
/// pool, for the first certificate it verifies, and sends ζ only for a `w` that a quorum
/// ([`Setup::quorum`]) of validators echoed. Two digests with a quorum each would share an
/// honest signer, so all honest ζ of a pool are computed under one `w`, whatever the shares of
/// the pool look like.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EchoMsg {
    pub height: u64,
    pub pool: u64,
    pub id: Vec<u8>,
    pub w_digest: Hash,
}

impl Signable for EchoMsg {
    const CTX: &'static [u8] = b"c1v2/echo";
    fn body_digest(&self) -> Hash {
        Hasher::new(Self::CTX)
            .u64(self.height)
            .u64(self.pool)
            .bytes(&self.id)
            .hash(&self.w_digest)
            .finish()
    }
}

impl EchoMsg {
    pub fn wire_bytes(&self) -> usize {
        8 + 8 + 2 + self.id.len() + 32
    }
}

/// `RelMsg = Sign_i(h, pool, id_h, digest(DC_h), digest(WC_h), z1_i, z3_i)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelMsg {
    pub height: u64,
    pub pool: u64,
    pub id: Vec<u8>,
    pub dc_digest: Hash,
    /// [`w_digest`] of the `w` this share was computed under: the one with an echo quorum.
    pub wc_digest: Hash,
    pub z1: Poly,
    pub z3: Poly,
}

impl Signable for RelMsg {
    const CTX: &'static [u8] = b"c1v2/rel";
    fn body_digest(&self) -> Hash {
        Hasher::new(Self::CTX)
            .u64(self.height)
            .u64(self.pool)
            .bytes(&self.id)
            .hash(&self.dc_digest)
            .hash(&self.wc_digest)
            .u64s(&self.z1.0)
            .u64s(&self.z3.0)
            .finish()
    }
}

pub fn w_digest(height: u64, pool: u64, id: &[u8], w: &Poly) -> Hash {
    Hasher::new(b"c1v2/w")
        .u64(height)
        .u64(pool)
        .bytes(id)
        .u64s(&w.0)
        .finish()
}

/// `vk_i = [s']_i + a [s]_i`, broadcast at the end of the DKG (spec §4 step 4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VkMsg {
    pub chain: u64,
    pub epoch: u64,
    /// Seed digest the sender derived; binds the value to `a`.
    pub rho: Hash,
    pub vk: Poly,
}

impl Signable for VkMsg {
    const CTX: &'static [u8] = b"c1v2/vk";
    fn body_digest(&self) -> Hash {
        Hasher::new(Self::CTX)
            .u64(self.chain)
            .u64(self.epoch)
            .hash(&self.rho)
            .u64s(&self.vk.0)
            .finish()
    }
}

/// A signed value that is one validator's evaluation of a shared polynomial.
pub trait SharePoint: Signable {
    /// The evaluation, as one row.
    fn row(&self) -> Vec<u64>;
    /// Whether two messages claim to be points of the same polynomial.
    fn same_instance(&self, other: &Self) -> bool;
    /// Packed wire size of the body.
    fn wire_bytes(&self, q_bits: u32) -> usize;
    /// Row length at ring degree `d`.
    fn row_len(d: usize) -> usize;
}

fn packed_len(count: usize, q_bits: u32) -> usize {
    (count * q_bits as usize).div_ceil(8)
}

impl SharePoint for PreMsg {
    fn row(&self) -> Vec<u64> {
        self.omega.0.clone()
    }
    fn same_instance(&self, o: &Self) -> bool {
        self.height == o.height
            && self.pool == o.pool
            && self.id == o.id
            && self.pool_rec == o.pool_rec
    }
    fn wire_bytes(&self, q_bits: u32) -> usize {
        8 + 8 + 2 + self.id.len() + 64 + packed_len(self.omega.0.len(), q_bits)
    }
    fn row_len(d: usize) -> usize {
        d
    }
}

impl SharePoint for RelMsg {
    fn row(&self) -> Vec<u64> {
        let mut r = Vec::with_capacity(self.z1.0.len() + self.z3.0.len());
        r.extend_from_slice(&self.z1.0);
        r.extend_from_slice(&self.z3.0);
        r
    }
    fn same_instance(&self, o: &Self) -> bool {
        self.height == o.height
            && self.pool == o.pool
            && self.id == o.id
            && self.wc_digest == o.wc_digest
    }
    fn wire_bytes(&self, q_bits: u32) -> usize {
        8 + 8 + 2 + self.id.len() + 64 + packed_len(self.z1.0.len() + self.z3.0.len(), q_bits)
    }
    fn row_len(d: usize) -> usize {
        2 * d
    }
}

impl SharePoint for VkMsg {
    fn row(&self) -> Vec<u64> {
        self.vk.0.clone()
    }
    fn same_instance(&self, o: &Self) -> bool {
        self.chain == o.chain && self.epoch == o.epoch && self.rho == o.rho
    }
    fn wire_bytes(&self, q_bits: u32) -> usize {
        16 + 32 + packed_len(self.vk.0.len(), q_bits)
    }
    fn row_len(d: usize) -> usize {
        d
    }
}

/// Actual packed encoding of a ring element, for size measurements.
pub fn pack_poly(p: &Poly, q_bits: u32) -> Vec<u8> {
    let mut out = Vec::new();
    pack_bits(&p.0, q_bits, &mut out);
    out
}

/// The result of decoding a set of signed points.
#[derive(Clone, Debug)]
pub struct Certified<T> {
    /// The polynomial at 0.
    pub value: Vec<u64>,
    /// At least `2f + 1` messages on the polynomial: the certificate.
    pub agree: Vec<Arc<Signed<T>>>,
    /// Validly signed messages off the polynomial.
    pub off: Vec<Arc<Signed<T>>>,
}

/// The seed of the decoder's column combinations: a hash of the signed digest of every message
/// decoded, so the coefficients are fixed only after every row is, and of `salt`, a value of
/// the decoding party that no signer knows.
///
/// Without the salt a signer could compute the seed for any row it considers sending, and try
/// rows until one that is off the polynomial passes the combinations (`q^-3` per try); such a
/// row among the first `f + 1` changes the decoded value. With it the signer cannot evaluate
/// the test, and a row off the polynomial passes with probability `q^-3` per decoding.
pub fn combination_seed(digests: &[Hash], salt: &Hash) -> Hash {
    let mut h = Hasher::new(b"c1v2/certify-seed")
        .hash(salt)
        .u64(digests.len() as u64);
    for d in digests {
        h = h.hash(d);
    }
    h.finish()
}

/// Decode signed points. Messages with a bad signature, a repeated signer, a malformed row, or
/// a different instance than `reference` are ignored, so no single message can block decoding.
/// Returns `NotYetDecodable` until at least [`Setup::agree_min`] of the points lie on one
/// polynomial of degree [`Setup::degree`].
pub fn certify<T: SharePoint>(
    setup: &Setup,
    shamir: &ShamirCtx,
    roster: &Roster,
    reference: &T,
    msgs: &[Arc<Signed<T>>],
    salt: &Hash,
) -> Result<Certified<T>, DecodeError> {
    let row_len = T::row_len(setup.params.d);
    let q = setup.params.q;
    let mut seen = vec![false; setup.n];
    let mut used: Vec<(&Arc<Signed<T>>, Vec<u64>)> = Vec::with_capacity(msgs.len());
    for m in msgs {
        if m.signer >= setup.n || seen[m.signer] || !m.body.same_instance(reference) {
            continue;
        }
        let row = m.body.row();
        if row.len() != row_len || row.iter().any(|&c| c >= q) || !m.verify(roster) {
            continue;
        }
        seen[m.signer] = true;
        used.push((m, row));
    }
    used.sort_by_key(|(m, _)| m.signer);
    let parties: Vec<usize> = used.iter().map(|(m, _)| m.signer).collect();
    let refs: Vec<&[u64]> = used.iter().map(|(_, r)| r.as_slice()).collect();
    let digests: Vec<Hash> = used.iter().map(|(m, _)| m.digest()).collect();
    let seed = combination_seed(&digests, salt);
    let decoded = shamir
        .decode_interleaved(setup.degree(), setup.agree_min(), &parties, &refs, &seed)
        .map_err(|_| DecodeError::NotYetDecodable)?;
    Ok(Certified {
        value: decoded.value_at_zero,
        agree: decoded.agree.iter().map(|&i| used[i].0.clone()).collect(),
        off: decoded.off.iter().map(|&i| used[i].0.clone()).collect(),
    })
}

/// Whether `m`, a validly signed point of the same instance, lies on the polynomial that
/// `certificate` (at least `f + 1` points known to be on it) defines. `None` if `m` is not a
/// well-formed, validly signed point of that instance.
pub fn on_certified_polynomial<T: SharePoint>(
    setup: &Setup,
    shamir: &ShamirCtx,
    roster: &Roster,
    certificate: &[Arc<Signed<T>>],
    m: &Signed<T>,
) -> Option<bool> {
    let k = setup.degree() + 1;
    let first = certificate.first()?;
    let row = m.body.row();
    if certificate.len() < k
        || m.signer >= setup.n
        || !m.body.same_instance(&first.body)
        || row.len() != T::row_len(setup.params.d)
        || row.iter().any(|&c| c >= setup.params.q)
        || !m.verify(roster)
    {
        return None;
    }
    if let Some(own) = certificate.iter().find(|c| c.signer == m.signer) {
        return Some(own.body.row() == row);
    }
    let parties: Vec<usize> = certificate[..k].iter().map(|c| c.signer).collect();
    let rows: Vec<Vec<u64>> = certificate[..k].iter().map(|c| c.body.row()).collect();
    let refs: Vec<&[u64]> = rows.iter().map(|r| r.as_slice()).collect();
    let expected = shamir.interpolate_at_party(&parties, &refs, m.signer)?;
    Some(expected == row)
}

/// Evidence that `bad`'s signer signed a value off the certified polynomial.
#[derive(Clone, Debug)]
pub struct OffPolynomial<T> {
    pub certificate: Vec<Arc<Signed<T>>>,
    pub bad: Arc<Signed<T>>,
}

impl<T: SharePoint> OffPolynomial<T> {
    pub fn culprit(&self) -> usize {
        self.bad.signer
    }

    /// The certificate is at least `2f + 1` validly signed points of one instance from distinct
    /// signers, all on the polynomial through its first `f + 1`, and `bad` is a validly signed
    /// point of the same instance, from another signer, off that polynomial. Every column is
    /// compared: no random combination is involved, so there is nothing to grind.
    pub fn verify(&self, setup: &Setup, shamir: &ShamirCtx, roster: &Roster) -> bool {
        let k = setup.degree() + 1;
        let Some(first) = self.certificate.first() else {
            return false;
        };
        if self.certificate.len() < setup.agree_min().max(k) {
            return false;
        }
        let mut seen = vec![false; setup.n];
        for m in &self.certificate {
            let row = m.body.row();
            if m.signer >= setup.n
                || seen[m.signer]
                || !m.body.same_instance(&first.body)
                || row.len() != T::row_len(setup.params.d)
                || row.iter().any(|&c| c >= setup.params.q)
                || !m.verify(roster)
            {
                return false;
            }
            seen[m.signer] = true;
        }
        if seen.get(self.bad.signer).copied().unwrap_or(true) {
            return false;
        }
        let basis = &self.certificate[..k];
        self.certificate[k..]
            .iter()
            .all(|m| on_certified_polynomial(setup, shamir, roster, basis, m) == Some(true))
            && on_certified_polynomial(setup, shamir, roster, basis, &self.bad) == Some(false)
    }
}

/// A W-certificate: `>= 2f + 1` PreMsgs for one `(h, id_h)` on one polynomial (spec §7).
#[derive(Clone, Debug)]
pub struct WCert {
    pub height: u64,
    pub id: Vec<u8>,
    pub pres: Vec<Arc<Signed<PreMsg>>>,
}

impl WCert {
    /// `w_h` if the certificate is valid: every message is validly signed by a distinct
    /// validator for `(height, id)`, there are at least `2f + 1`, and all lie on one polynomial.
    pub fn verify(
        &self,
        setup: &Setup,
        shamir: &ShamirCtx,
        roster: &Roster,
        salt: &Hash,
    ) -> Option<Poly> {
        let first = self.pres.first()?;
        if first.body.height != self.height || first.body.id != self.id {
            return None;
        }
        let c = certify(setup, shamir, roster, &first.body, &self.pres, salt).ok()?;
        (c.off.is_empty() && c.agree.len() == self.pres.len()).then_some(Poly(c.value))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CombineError {
    NotYetDecodable,
    Key(C1Error),
}

pub struct Combined {
    pub key: IdentityKey,
    pub certificate: Vec<Arc<Signed<RelMsg>>>,
    pub off: Vec<Arc<Signed<RelMsg>>>,
}

/// `Comb(h)` (spec §9): decode `(z1, z3)` from any set of RelMsgs for `(h, pool, id, w)`, rebuild
/// the first block, and return the key if `KeyValid` holds.
#[allow(clippy::too_many_arguments)]
pub fn combine(
    setup: &Setup,
    ring: &RingCtx,
    shamir: &ShamirCtx,
    roster: &Roster,
    mpk: &Mpk,
    height: u64,
    pool: u64,
    id: &[u8],
    w: &Poly,
    rels: &[Arc<Signed<RelMsg>>],
    salt: &Hash,
) -> Result<Combined, CombineError> {
    let d = ring.d;
    let wc_digest = w_digest(height, pool, id, w);
    let reference = RelMsg {
        height,
        pool,
        id: id.to_vec(),
        dc_digest: [0; 32],
        wc_digest,
        z1: Poly(Vec::new()),
        z3: Poly(Vec::new()),
    };
    let well_formed = rels;
    let (value, certificate, off) = if setup.mech.on(Mechanism::RobustCombine) {
        let c = certify(setup, shamir, roster, &reference, well_formed, salt)
            .map_err(|_| CombineError::NotYetDecodable)?;
        (c.value, c.agree, c.off)
    } else {
        // v1 behaviour: interpolate the first t shares that arrive.
        let k = setup.degree() + 1;
        let mut used: Vec<Arc<Signed<RelMsg>>> = Vec::new();
        for m in well_formed {
            if m.body.z1.0.len() == d
                && m.body.z3.0.len() == d
                && m.body.same_instance(&reference)
                && m.verify(roster)
                && !used.iter().any(|u| u.signer == m.signer)
            {
                used.push(m.clone());
            }
            if used.len() == k {
                break;
            }
        }
        if used.len() < k {
            return Err(CombineError::NotYetDecodable);
        }
        let parties: Vec<usize> = used.iter().map(|m| m.signer).collect();
        let rows: Vec<Vec<u64>> = used.iter().map(|m| m.body.row()).collect();
        let refs: Vec<&[u64]> = rows.iter().map(|r| r.as_slice()).collect();
        let value = shamir
            .interpolate_at_zero(&parties, &refs)
            .ok_or(CombineError::NotYetDecodable)?;
        (value, used, Vec::new())
    };
    let z1 = Poly(value[..d].to_vec());
    let z3 = Poly(value[d..].to_vec());
    let (c0, _c1) = ring.decomp(&ring.sub(&mpk.t, w));
    let h_id = ring.expand_h_id(id);
    let key = IdentityKey::complete(ring, mpk, &h_id, z1, c0, z3);
    ibe::key_valid(ring, mpk, &setup.key_bounds(), id, &key).map_err(CombineError::Key)?;
    Ok(Combined {
        key,
        certificate,
        off,
    })
}

/// A key posted by one combiner. Anyone checks it with `KeyValid`; no shares are needed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PostedKey {
    pub height: u64,
    pub id: Vec<u8>,
    /// [`IdentityKey::to_posted_bytes`].
    pub bytes: Vec<u8>,
}

impl PostedKey {
    pub fn verify(&self, setup: &Setup, ring: &RingCtx, mpk: &Mpk) -> Option<IdentityKey> {
        let key = IdentityKey::from_posted_bytes(ring, mpk, &self.id, &self.bytes).ok()?;
        ibe::key_valid(ring, mpk, &setup.key_bounds(), &self.id, &key).ok()?;
        Some(key)
    }
}
