//! Anchors: what makes one validator's stored share of one key checkable by itself at release.
//!
//! **The mechanism** (`docs/horizon/04-precoin-commitment.md` §5; "Route F" of the workshop's
//! L12 lane). In the session that makes a stored share, before the session's check coin, each
//! validator commits to one Merkle root over its leaves, one per key:
//! `H(session, validator, key, salt, mask share, anchored share)`. After the coin it posts, per
//! key, the fingerprint `ψ = ⟨ρ, anchored share⟩ + mask share`, with `ρ` drawn from the coin and
//! the key's index, and the session checks that the fingerprints of each key lie on one
//! polynomial of the stored degree. A release vote is the share, the mask share, the salt and
//! the leaf's path; it is **valid** if it opens the validator's leaf and has the validator's
//! fingerprint ([`AnchorEntry::admits`]).
//!
//! **Why a valid vote is the right share, whenever the validator was corrupted.** The honest
//! validators' fingerprints are true values of `Ψ = ⟨ρ, S⟩ + M` (`S` the stored sharing, `M`
//! the mask sharing), and they are at least `2f + 1`, more than the stored degree, so the one
//! polynomial on which all `n` fingerprints lie is `Ψ`. A validator that was honest when it
//! committed hashed its true share, and a valid vote opens that hash. A validator that was
//! corrupt when it committed hashed some `(σ', μ')` before `ρ` existed; its vote is valid only
//! if `⟨ρ, σ' - σ⟩ = μ - μ'`, which for `σ' != σ` holds for a fraction `1 / |K|` of the `ρ`
//! (`K = GF(3329^13)`, `2^-152`), and a vote that opens the leaf with another share needs a hash
//! collision. Neither half suffices alone: a fingerprint without the hash is met by any share
//! that solves one linear equation once `ρ` is public, and a hash without the fingerprint binds
//! a corrupt validator only to the wrong share it chose.
//!
//! **Why the field is the challenge field.** A wrong share that passes is not caught by
//! anything else when it is wrong only in the rows of the randomness behind `z`: `ek` binds `ŝ`
//! and nothing public binds `z`. A release from a set of votes that contains it gives another
//! `z`, and two releasers with different sets would hold different keys. So the per-share error
//! is the protocol's other statistical error, `3329^-13`, and the field is the one the checks
//! use already. A field of four coordinates (`2^-47`) would save 13 bytes per validator per key
//! of public record and needs its own arithmetic.
//!
//! **Offsets.** A reshared share is `W - M'` with `W` opened in the output phase, after the
//! coin. What its holder can commit to before the coin is `M'`; so a share is anchored as
//! `share - offset` with the public `offset` (`W` for a reshare, nothing otherwise), and a vote
//! is checked as `share - offset`.
use crate::{
    ext::{EXT_BYTES, EXT_DEG, Ext},
    field::F,
};
use pqtr_core::{
    Hash,
    merkle::{self, Path, Tree},
    sha3_256,
};
use zeroize::Zeroize;

/// Bytes of the salt of a leaf.
pub const SALT: usize = 32;

/// The leaf of validator `validator`'s anchored share of key `key` of `session`.
pub fn leaf(session: &Hash, validator: usize, key: usize, salt: &[u8; SALT], mask: Ext, anchored: &[F]) -> Hash {
    let mut bytes = Vec::with_capacity(23 + 32 + 16 + SALT + EXT_BYTES + 2 * anchored.len());
    bytes.extend_from_slice(b"pqtr/mpc/v2/anchor-leaf");
    bytes.extend_from_slice(session);
    bytes.extend_from_slice(&(validator as u64).to_le_bytes());
    bytes.extend_from_slice(&(key as u64).to_le_bytes());
    bytes.extend_from_slice(salt);
    bytes.extend_from_slice(&mask.encode());
    for v in anchored {
        bytes.extend_from_slice(&v.0.to_le_bytes());
    }
    let h = merkle::leaf(&bytes);
    bytes.zeroize();
    h
}

/// The weights of key `key`'s fingerprint, from the coin of the session that anchors it.
pub fn rho(coin: &Hash, key: usize, len: usize) -> Vec<Ext> {
    Ext::sample_shake(b"pqtr/mpc/v2/anchor-rho", &[coin, &(key as u64).to_le_bytes()], len)
}

/// `⟨ρ, anchored⟩ + mask`.
pub fn fingerprint(rho: &[Ext], anchored: &[F], mask: Ext) -> Ext {
    debug_assert_eq!(rho.len(), anchored.len());
    anchored.iter().zip(rho).fold(mask, |a, (&v, r)| a + r.scale(v))
}

/// The mask share of a key from its `EXT_DEG` rows.
pub fn mask_of(rows: &[F]) -> Ext {
    let mut e = Ext::ZERO;
    e.0.copy_from_slice(&rows[..EXT_DEG]);
    e
}

/// What a validator keeps beside its stored share of one key, and sends with it at release: its
/// mask share, the salt, and the path of the leaf under the root it committed to. The mask
/// share and the salt are secret until the release (the mask share hides the fingerprint's
/// value at 0), so they are wiped when dropped.
#[derive(Clone)]
pub struct Opening {
    pub mask: Ext,
    pub salt: [u8; SALT],
    pub path: Path,
}

impl Drop for Opening {
    fn drop(&mut self) {
        self.mask.zeroize();
        self.salt.zeroize();
    }
}

/// The path; never the mask share or the salt.
impl std::fmt::Debug for Opening {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Opening").field("path", &self.path.index).finish_non_exhaustive()
    }
}

impl Opening {
    /// Wire form: mask share, salt, leaf index, siblings.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(EXT_BYTES + SALT + 4 + 32 * self.path.siblings.len());
        out.extend_from_slice(&self.mask.encode());
        out.extend_from_slice(&self.salt);
        out.extend_from_slice(&self.path.index.to_le_bytes());
        for s in &self.path.siblings {
            out.extend_from_slice(s);
        }
        out
    }

    /// The inverse of [`Opening::encode`]: `None` unless the bytes are one in canonical form.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let fixed = EXT_BYTES + SALT + 4;
        if bytes.len() < fixed || !(bytes.len() - fixed).is_multiple_of(32) {
            return None;
        }
        let mask = Ext::decode(bytes[..EXT_BYTES].try_into().ok()?)?;
        let salt: [u8; SALT] = bytes[EXT_BYTES..EXT_BYTES + SALT].try_into().ok()?;
        let index = u32::from_le_bytes(bytes[EXT_BYTES + SALT..fixed].try_into().ok()?);
        let siblings = bytes[fixed..].chunks_exact(32).map(|c| c.try_into().expect("32 bytes")).collect();
        Some(Self { mask, salt, path: Path { index, siblings } })
    }
}

/// What every validator's record for one key has in common.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AnchorHeader {
    /// The session that anchored the shares, and its check coin.
    pub session: Hash,
    pub coin: Hash,
    /// The key's index in that session, and the session's number of keys (leaves per root).
    pub key: u32,
    pub keys: u32,
    /// Validators the record has a place for (indices `0..n`).
    pub n: u32,
    /// Shares are anchored as `share - offset`; empty for an offset of zero.
    pub offset: Vec<F>,
}

impl AnchorHeader {
    fn digest(&self) -> Hash {
        let offset: Vec<u8> = self.offset.iter().flat_map(|v| v.0.to_le_bytes()).collect();
        let shape = [self.key, self.keys, self.n].map(u32::to_le_bytes).concat();
        sha3_256(&[b"pqtr/mpc/v2/anchor-header", &self.session, &self.coin, &shape, &offset])
    }

    /// The share as it was anchored.
    fn anchored(&self, share: &[F]) -> Option<Vec<F>> {
        match self.offset.len() {
            0 => Some(share.to_vec()),
            len if len == share.len() => Some(share.iter().zip(&self.offset).map(|(&s, &o)| s - o).collect()),
            _ => None,
        }
    }
}

fn record_leaf(validator: usize, record: Option<(Hash, Ext)>) -> Hash {
    match record {
        Some((root, fp)) => merkle::leaf(&[b"pqtr/mpc/v2/anchor-record".as_slice(), &(validator as u64).to_le_bytes(), &root, &fp.encode()].concat()),
        None => merkle::leaf(&[b"pqtr/mpc/v2/anchor-none".as_slice(), &(validator as u64).to_le_bytes()].concat()),
    }
}

/// The public record of one key: per validator, the root it committed to and the fingerprint it
/// posted (`None` for a validator that holds no share of the key). Every validator reads it off
/// the chain of the session that anchored the key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyAnchor {
    pub header: AnchorHeader,
    pub records: Vec<Option<(Hash, Ext)>>,
}

impl KeyAnchor {
    fn records_tree(&self) -> Tree {
        Tree::new((0..self.records.len()).map(|j| record_leaf(j, self.records[j])).collect()).expect("a record per validator")
    }

    /// One hash for the record: the header and the Merkle root of the validators' records.
    pub fn digest(&self) -> Hash {
        digest_of(&self.header, &self.records_tree().root())
    }

    /// Validator `j`'s record with the path that ties it to [`KeyAnchor::digest`].
    pub fn entry(&self, j: usize) -> Option<AnchorEntry> {
        let (root, fingerprint) = (*self.records.get(j)?)?;
        let tree = self.records_tree();
        Some(AnchorEntry { header: self.header.clone(), records_root: tree.root(), validator: j, root, fingerprint, path: tree.path(j as u32)? })
    }

    /// Is `share` with `opening` validator `j`'s anchored share?
    pub fn admits(&self, j: usize, share: &[F], opening: &Opening) -> bool {
        match self.records.get(j) {
            Some(Some((root, fp))) => admits(&self.header, j, root, *fp, share, opening),
            _ => false,
        }
    }
}

fn digest_of(header: &AnchorHeader, records_root: &Hash) -> Hash {
    sha3_256(&[b"pqtr/mpc/v2/anchor-digest", &header.digest(), records_root])
}

fn admits(header: &AnchorHeader, j: usize, root: &Hash, fp: Ext, share: &[F], opening: &Opening) -> bool {
    let Some(mut anchored) = header.anchored(share) else { return false };
    let leaf = leaf(&header.session, j, header.key as usize, &opening.salt, opening.mask, &anchored);
    let ok = opening.path.verify(root, header.keys, leaf) && fingerprint(&rho(&header.coin, header.key as usize, anchored.len()), &anchored, opening.mask) == fp;
    anchored.zeroize();
    ok
}

/// One validator's record of one key, with what ties it to the record's digest: what evidence
/// about that validator's vote carries, instead of the whole record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AnchorEntry {
    pub header: AnchorHeader,
    pub records_root: Hash,
    pub validator: usize,
    pub root: Hash,
    pub fingerprint: Ext,
    pub path: Path,
}

impl AnchorEntry {
    /// The digest of the key's record this entry claims to be part of.
    pub fn record_digest(&self) -> Hash {
        digest_of(&self.header, &self.records_root)
    }

    /// Is this entry validator `validator`'s record under `records_root`?
    pub fn belongs(&self) -> bool {
        self.path.index as usize == self.validator && self.path.verify(&self.records_root, self.header.n, record_leaf(self.validator, Some((self.root, self.fingerprint))))
    }

    /// Is `share` with `opening` this validator's anchored share?
    pub fn admits(&self, share: &[F], opening: &Opening) -> bool {
        admits(&self.header, self.validator, &self.root, self.fingerprint, share, opening)
    }
}

/// A trusted dealer's anchors for given shares of one key, for benchmarks and tests of the
/// release side: shares of validators `0..shares.len()` (of degree `degree`), a uniform mask
/// sharing of that degree, fresh salts, a random session and coin. What a session's members
/// would commit to and post if they held these shares; nothing of the protocol uses it.
pub fn dealt(degree: usize, shares: &[Vec<F>]) -> (KeyAnchor, Vec<Opening>) {
    let n = shares.len();
    let rand32 = || {
        let mut v = [0u8; 32];
        getrandom::fill(&mut v).unwrap();
        v
    };
    let (session, coin) = (rand32(), rand32());
    let xs = crate::sharing::parties(n);
    // One random polynomial of degree `degree` per coordinate, at every validator's point.
    let mut masks = vec![Ext::ZERO; n];
    for c in 0..EXT_DEG {
        let coef = crate::sharing::random(degree + 1);
        for (m, &x) in masks.iter_mut().zip(&xs) {
            m.0[c] = coef.iter().rev().fold(F(0), |a, &k| a * x + k);
        }
    }
    let len = shares[0].len();
    let r = rho(&coin, 0, len);
    let mut records = Vec::with_capacity(n);
    let mut openings = Vec::with_capacity(n);
    for (j, share) in shares.iter().enumerate() {
        let salt = rand32();
        let tree = Tree::new(vec![leaf(&session, j, 0, &salt, masks[j], share)]).expect("one leaf");
        records.push(Some((tree.root(), fingerprint(&r, share, masks[j]))));
        openings.push(Opening { mask: masks[j], salt, path: tree.path(0).expect("one leaf") });
    }
    (KeyAnchor { header: AnchorHeader { session, coin, key: 0, keys: 1, n: n as u32, offset: Vec::new() }, records }, openings)
}
