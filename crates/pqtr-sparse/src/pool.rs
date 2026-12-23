//! Distributed sparse Module-LWE key and signing-pool ceremonies (`SparseLatticePool`) with
//! sum-only aggregation, `O(1)` per-validator communication across `n = 100 .. 100,000`,
//! Merkle-committed per-seat BDLOP share commitments for attributable blame, and byte-exact
//! `pqtr_sign::lattice::verify` signature compatibility.
//!
//! 1. Only the dealers of a [`RankedCut`] deal (about 390 at `1 - 2^-128`, never more than
//!    `CohortParams::m_qual_max`): each Shamir-shares, at degree `f` across all `n` seats via
//!    [`NttShamirDomain`], both `S^(d)(X) in R_q^L[X]` with `S^(d)(0) = s^(d)` and
//!    `B^(d)(X) in R_q^K[X]` with `B^(d)(0) = A s^(d) + e^(d)`. No dealer publishes
//!    `A s^(d) + e^(d)` (or `A p^(d) + p'^(d)` for a pool).
//! 2. Each seat sums what it received across the cut. Only `f + 1` basis seats open their
//!    *summed* `B` share, which interpolates to the aggregate `b = sum_d (A s^(d) + e^(d))`.
//!    Corrupting `<= f` seats shows `f` points of each honest dealer's uniform degree-`f`
//!    polynomials and nothing of an individual `A s^(d) + e^(d)`.
//! 3. Each seat's summed share is bound by a BDLOP commitment
//!    `(B_0 r, B_1 r + share)` whose short randomness `r` is the sum of per-dealer seeds the
//!    seat received. The `n` commitments are Merkle-committed: the ceremony publishes a 32-byte
//!    root, and a partial signature opens its own two leaves. A partial that verifies opens the
//!    committed share (binding under Module-SIS, by the same equations and norm bound as
//!    `pqtr_sign::lattice::verify_partial`), so a wrong `z` share is attributable.
//! 4. Every norm bound (`vk.norm_bound_sq`, the commitment-opening bound) is sized once from
//!    `CohortParams::m_qual_max`. A pool therefore admits its whole cut whatever the size of the
//!    key ceremony's cut was, and the verify key does not depend on how many dealers showed up.

use crate::{
    SparseError, SparseSeat,
    ntt_shamir::NttShamirDomain,
    sortition::{
        AnonDealerCredential, AnonRoster, CohortParams, CutEntry, RankedCut, TicketGuard,
        TicketView, anon_ticket_wire_bytes,
    },
};
use pqtr_arith::zq32::Ntt32;
use pqtr_core::{
    Hash, keccak,
    merkle::{Path as MerklePath, Tree as MerkleTree},
    shake256,
};
use pqtr_sign::{
    SignError,
    lattice::{
        B_INF, BdlopCommitment, CommitteePublic, D, K, K0, L, MR, Poly, PoolPublic, PoolSeatShare,
        PublicMatrices, Q, Q_BITS, Seat, SeatKeyShare, ShamirDomain, ThresholdSignature, VerifyKey,
        ZERO_POLY, ZQ, bdlop_norm_bound_sq, derive_challenge, expand_challenge_signed, from_signed,
        max_abs, norm2_sq, poly_add, signature_norm_bound_sq, signed_to_poly, vec_add, vec_sub,
    },
};
use std::{
    collections::BTreeMap,
    sync::{Arc, LazyLock},
};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

/// `R_q` polynomials one dealer sends one seat: the `L` secret-share and `K` public-share rows.
pub const DEAL_DIM: usize = L + K;

fn ring_root_512() -> u32 {
    (2u32..)
        .map(|g| ZQ.pow_public(g, (Q as u64 - 1) / (2 * D as u64)))
        .find(|&w| ZQ.pow_public(w, D as u64) == Q - 1)
        .expect("512th root of unity exists in Z_q")
}

static RING_NTT: LazyLock<Ntt32> =
    LazyLock::new(|| Ntt32::new(Q, D, D.trailing_zeros(), ring_root_512()));

fn ntt_poly(p: &Poly) -> Poly {
    let mut out = *p;
    RING_NTT.forward(&mut out);
    out
}

fn intt_poly(p: &Poly) -> Poly {
    let mut out = *p;
    RING_NTT.inverse(&mut out);
    out
}

fn mat_vec_coeff(mat_hat: &[Vec<Poly>], v_coeff: &[Poly]) -> Vec<Poly> {
    let v_hat: Vec<Poly> = v_coeff.iter().map(ntt_poly).collect();
    mat_hat
        .iter()
        .map(|row| {
            let mut acc = ZERO_POLY;
            for (m_ij, v_j) in row.iter().zip(&v_hat) {
                ZQ.mul_add_lanes(&mut acc, m_ij, v_j);
            }
            intt_poly(&acc)
        })
        .collect()
}

fn scalar_vec_coeff(c_coeff: &Poly, v_coeff: &[Poly]) -> Vec<Poly> {
    let c_hat = ntt_poly(c_coeff);
    v_coeff
        .iter()
        .map(|p| {
            let mut p_hat = ntt_poly(p);
            ZQ.mul_lanes(&mut p_hat, &c_hat);
            intt_poly(&p_hat)
        })
        .collect()
}

fn sample_cbd2_vec(tag: &[u8], parts: &[&[u8]], count: usize) -> Vec<Poly> {
    let mut bytes = Zeroizing::new(vec![0u8; count * (D / 2)]);
    let mut all = Vec::with_capacity(parts.len() + 1);
    all.push(tag);
    all.extend_from_slice(parts);
    shake256(&all, &mut bytes);
    bytes
        .as_chunks::<{ D / 2 }>()
        .0
        .iter()
        .map(|chunk| {
            let mut p = ZERO_POLY;
            for (i, &b) in chunk.iter().enumerate() {
                let a0 = (b & 1) + ((b >> 1) & 1);
                let b0 = ((b >> 2) & 1) + ((b >> 3) & 1);
                p[2 * i] = from_signed(a0 as i64 - b0 as i64);
                let a1 = ((b >> 4) & 1) + ((b >> 5) & 1);
                let b1 = ((b >> 6) & 1) + ((b >> 7) & 1);
                p[2 * i + 1] = from_signed(a1 as i64 - b1 as i64);
            }
            p
        })
        .collect()
}

fn sample_wide_mask_vec(tag: &[u8], parts: &[&[u8]], count: usize) -> Vec<Poly> {
    let mut bytes = Zeroizing::new(vec![0u8; count * D * 4]);
    let mut all = Vec::with_capacity(parts.len() + 1);
    all.push(tag);
    all.extend_from_slice(parts);
    shake256(&all, &mut bytes);
    bytes
        .as_chunks::<{ D * 4 }>()
        .0
        .iter()
        .map(|chunk| {
            std::array::from_fn(|i| {
                let base = i * 4;
                let u0 = u16::from_le_bytes([chunk[base], chunk[base + 1]]) as i64;
                let u1 = u16::from_le_bytes([chunk[base + 2], chunk[base + 3]]) as i64;
                from_signed(u0 - u1)
            })
        })
        .collect()
}

fn sample_uniform_vec(tag: &[u8], parts: &[&[u8]], count: usize) -> Vec<Poly> {
    let mut buf = Zeroizing::new(vec![0u8; count * D * 5]);
    let mut all = Vec::with_capacity(parts.len() + 2);
    all.push(tag);
    all.extend_from_slice(parts);
    shake256(&all, &mut buf);
    let mut out = vec![ZERO_POLY; count];
    let mut idx = 0usize;
    let mut extra_ctr = 0u32;
    for poly in &mut out {
        let mut filled = 0usize;
        while filled < D {
            if idx + 4 > buf.len() {
                extra_ctr += 1;
                let ctr_bytes = extra_ctr.to_le_bytes();
                let mut retry = all.clone();
                retry.push(&ctr_bytes);
                shake256(&retry, &mut buf);
                idx = 0;
            }
            let raw = u32::from_le_bytes([buf[idx], buf[idx + 1], buf[idx + 2], buf[idx + 3]])
                & ((1u32 << Q_BITS) - 1);
            idx += 4;
            if raw < Q {
                poly[filled] = raw;
                filled += 1;
            }
        }
    }
    out
}

fn commit_leaf_hash(seat: SparseSeat, c: &BdlopCommitment) -> Hash {
    let mut bytes = Vec::with_capacity(4 + (K0 + L) * D * 4);
    bytes.extend_from_slice(&seat.to_le_bytes());
    for p in c.t0.iter().chain(&c.t1) {
        for &v in p {
            bytes.extend_from_slice(&v.to_le_bytes());
        }
    }
    keccak(&[b"pqtr/sparse/v1/pool-commit-leaf", &bytes])
}

fn bdlop_commit(matrices: &PublicMatrices, r: &[Poly], share: &[Poly]) -> BdlopCommitment {
    BdlopCommitment {
        t0: mat_vec_coeff(&matrices.b0_hat, r),
        t1: vec_add(&mat_vec_coeff(&matrices.b1_hat, r), share),
    }
}

const KEY_ENV_TAG: &[u8] = b"pqtr/sparse/v1/pool-key-env";
const POOL_ENV_TAG: &[u8] = b"pqtr/sparse/v1/pool-nonce-env";

fn hash_seat_envelope(
    tag: &[u8],
    extra: &[u8],
    seat: SparseSeat,
    r_seed: &Hash,
    secret_share: &[Poly],
    public_share: &[Poly],
    scratch: &mut Vec<u8>,
) -> Hash {
    scratch.clear();
    scratch.extend_from_slice(extra);
    scratch.extend_from_slice(&seat.to_le_bytes());
    scratch.extend_from_slice(r_seed);
    for p in secret_share.iter().chain(public_share) {
        for &c in p {
            scratch.extend_from_slice(&c.to_le_bytes());
        }
    }
    keccak(&[tag, scratch])
}

/// Share `secret_all` at degree `f` with uniform high coefficients expanded from `(tag, parts)`.
fn share_with_uniform_high(
    domain: &NttShamirDomain,
    secret_all: &[Poly],
    tag: &[u8],
    parts: &[&[u8]],
) -> Vec<Vec<Poly>> {
    let dim = secret_all.len();
    let high_flat = sample_uniform_vec(tag, parts, domain.f * dim);
    let high_coeffs: Vec<Vec<Poly>> = (0..domain.f)
        .map(|deg| high_flat[deg * dim..(deg + 1) * dim].to_vec())
        .collect();
    domain.share_rq_vec(secret_all, &high_coeffs)
}

// ---- Sparse one-shot dealer messages (no per-dealer public key on the transcript) ----

/// What one dealer sends one seat: degree-`f` shares of its secret and public polynomials, and a
/// 32-byte seed for the seat's commitment randomness.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeatEnvelope {
    pub seat: SparseSeat,
    pub secret_share: Vec<Poly>,
    pub public_share: Vec<Poly>,
    pub bdlop_seed: Hash,
    /// Path of this envelope's hash to the dealer's signed `header_digest`.
    pub path: MerklePath,
}

/// One dealer's contribution to the committee master-key ceremony. `A s^(d) + e^(d)` is not in
/// it: each seat gets degree-`f` shares of `s^(d)` and of `B^(d)(X)` with
/// `B^(d)(0) = A s^(d) + e^(d)`.
pub struct SparseKeyDealing {
    /// Merkle root over the `n` seat-envelope hashes; the dealer's ticket signs it.
    pub header_digest: Hash,
    /// `[seat][0..L]` degree-`f` share of `s^(d)`.
    pub s_shares: Vec<Vec<Poly>>,
    /// `[seat][0..K]` degree-`f` share of `B^(d)(X)`.
    pub b_shares: Vec<Vec<Poly>>,
    /// Per-seat seed of the short commitment randomness `r_{s,seat}^(d)`.
    pub bdlop_seeds: Vec<Hash>,
    env_tree: MerkleTree,
}

/// One dealer's contribution to signing pool `pool`; `A p^(d) + p'^(d)` is not in it.
pub struct SparsePoolDealing {
    pub pool: u32,
    pub header_digest: Hash,
    /// `[seat][0..L]` degree-`f` share of `p^(d)`.
    pub p_shares: Vec<Vec<Poly>>,
    /// `[seat][0..K]` degree-`f` share of `W^(d)(X)` with `W^(d)(0) = A p^(d) + p'^(d)`.
    pub w_shares: Vec<Vec<Poly>>,
    pub bdlop_seeds: Vec<Hash>,
    env_tree: MerkleTree,
}

/// Split shared rows into per-seat parts and commit every seat's envelope.
#[allow(clippy::type_complexity)]
fn seal_envelopes(
    all_shares: Vec<Vec<Poly>>,
    tag: &[u8],
    extra: &[u8],
    seed_of: impl Fn(&[u8; 4]) -> Hash,
) -> (Vec<Vec<Poly>>, Vec<Vec<Poly>>, Vec<Hash>, MerkleTree) {
    let n = all_shares.len();
    let (mut secret, mut public) = (Vec::with_capacity(n), Vec::with_capacity(n));
    let (mut seeds, mut env_hashes) = (Vec::with_capacity(n), Vec::with_capacity(n));
    let mut env_buf = Vec::with_capacity(extra.len() + 4 + 32 + DEAL_DIM * D * 4);
    for (seat, mut sh) in all_shares.into_iter().enumerate() {
        let public_part = sh.split_off(L);
        let r_seed = seed_of(&(seat as u32).to_le_bytes());
        env_hashes.push(hash_seat_envelope(
            tag,
            extra,
            seat as SparseSeat,
            &r_seed,
            &sh,
            &public_part,
            &mut env_buf,
        ));
        secret.push(sh);
        public.push(public_part);
        seeds.push(r_seed);
    }
    let tree = MerkleTree::new(env_hashes).expect("n >= 4");
    (secret, public, seeds, tree)
}

fn envelope_of(
    seat: SparseSeat,
    secret: &[Vec<Poly>],
    public: &[Vec<Poly>],
    seeds: &[Hash],
    tree: &MerkleTree,
) -> Option<SeatEnvelope> {
    let i = seat as usize;
    Some(SeatEnvelope {
        seat,
        secret_share: secret.get(i)?.clone(),
        public_share: public.get(i)?.clone(),
        bdlop_seed: *seeds.get(i)?,
        path: tree.path(seat)?,
    })
}

fn envelope_ok(
    tag: &[u8],
    extra: &[u8],
    header_digest: &Hash,
    n: usize,
    env: &SeatEnvelope,
) -> bool {
    env.secret_share.len() == L
        && env.public_share.len() == K
        && (env.seat as usize) < n
        && env.path.index == env.seat
        && env.path.verify(
            header_digest,
            n as u32,
            hash_seat_envelope(
                tag,
                extra,
                env.seat,
                &env.bdlop_seed,
                &env.secret_share,
                &env.public_share,
                &mut Vec::new(),
            ),
        )
}

/// Whether the whole dealing hashes to its header (what the `n` seats check between them).
fn dealing_matches_header(
    tag: &[u8],
    extra: &[u8],
    header_digest: &Hash,
    secret: &[Vec<Poly>],
    public: &[Vec<Poly>],
    seeds: &[Hash],
) -> bool {
    let mut buf = Vec::new();
    let hashes: Vec<Hash> = (0..secret.len())
        .map(|i| {
            hash_seat_envelope(
                tag,
                extra,
                i as SparseSeat,
                &seeds[i],
                &secret[i],
                &public[i],
                &mut buf,
            )
        })
        .collect();
    MerkleTree::new(hashes).is_some_and(|t| t.root() == *header_digest)
}

impl SparseKeyDealing {
    /// Generate one dealer's degree-`f` key dealing across all `n` seats in `O(n log n)`.
    pub fn deal(domain: &NttShamirDomain, matrices: &PublicMatrices, deal_seed: &Hash) -> Self {
        let mut se = sample_cbd2_vec(b"pqtr/sparse/v1/pool-key-se", &[deal_seed], L + K);
        let b0 = vec_add(&mat_vec_coeff(&matrices.a_hat, &se[..L]), &se[L..]);
        let mut secret_all = Vec::with_capacity(DEAL_DIM);
        secret_all.extend_from_slice(&se[..L]);
        secret_all.extend_from_slice(&b0);
        for p in &mut se {
            p.zeroize();
        }
        let all_shares = share_with_uniform_high(
            domain,
            &secret_all,
            b"pqtr/sparse/v1/pool-key-high",
            &[deal_seed],
        );
        for p in &mut secret_all {
            p.zeroize();
        }
        let (s_shares, b_shares, bdlop_seeds, env_tree) =
            seal_envelopes(all_shares, KEY_ENV_TAG, &[], |seat| {
                keccak(&[b"pqtr/sparse/v1/pool-key-rseed", deal_seed, seat])
            });
        Self {
            header_digest: env_tree.root(),
            s_shares,
            b_shares,
            bdlop_seeds,
            env_tree,
        }
    }

    /// The message this dealer sends `seat`.
    pub fn envelope(&self, seat: SparseSeat) -> Option<SeatEnvelope> {
        envelope_of(
            seat,
            &self.s_shares,
            &self.b_shares,
            &self.bdlop_seeds,
            &self.env_tree,
        )
    }

    /// What a seat checks on receipt: its envelope is the one under the signed header.
    pub fn verify_envelope(header_digest: &Hash, n: usize, env: &SeatEnvelope) -> bool {
        envelope_ok(KEY_ENV_TAG, &[], header_digest, n, env)
    }
}

impl SparsePoolDealing {
    /// Generate one dealer's degree-`f` pool dealing across all `n` seats in `O(n log n)`.
    pub fn deal(
        domain: &NttShamirDomain,
        matrices: &PublicMatrices,
        pool: u32,
        deal_seed: &Hash,
    ) -> Self {
        let p_bytes = pool.to_le_bytes();
        let mut pp = sample_wide_mask_vec(
            b"pqtr/sparse/v1/pool-nonce-pp",
            &[deal_seed, &p_bytes],
            L + K,
        );
        let w0 = vec_add(&mat_vec_coeff(&matrices.a_hat, &pp[..L]), &pp[L..]);
        let mut secret_all = Vec::with_capacity(DEAL_DIM);
        secret_all.extend_from_slice(&pp[..L]);
        secret_all.extend_from_slice(&w0);
        for p in &mut pp {
            p.zeroize();
        }
        let all_shares = share_with_uniform_high(
            domain,
            &secret_all,
            b"pqtr/sparse/v1/pool-nonce-high",
            &[deal_seed, &p_bytes],
        );
        for p in &mut secret_all {
            p.zeroize();
        }
        let (p_shares, w_shares, bdlop_seeds, env_tree) =
            seal_envelopes(all_shares, POOL_ENV_TAG, &p_bytes, |seat| {
                keccak(&[
                    b"pqtr/sparse/v1/pool-nonce-rseed",
                    deal_seed,
                    &p_bytes,
                    seat,
                ])
            });
        Self {
            pool,
            header_digest: env_tree.root(),
            p_shares,
            w_shares,
            bdlop_seeds,
            env_tree,
        }
    }

    pub fn envelope(&self, seat: SparseSeat) -> Option<SeatEnvelope> {
        envelope_of(
            seat,
            &self.p_shares,
            &self.w_shares,
            &self.bdlop_seeds,
            &self.env_tree,
        )
    }

    pub fn verify_envelope(header_digest: &Hash, n: usize, pool: u32, env: &SeatEnvelope) -> bool {
        envelope_ok(POOL_ENV_TAG, &pool.to_le_bytes(), header_digest, n, env)
    }
}

// ---- Public directories and secret shares ----

/// The `n` per-seat BDLOP commitments of one ceremony under a 32-byte Merkle root.
#[derive(Clone)]
pub struct SparseCommitDirectory {
    pub root: Hash,
    commits: Vec<BdlopCommitment>,
    tree: Arc<MerkleTree>,
}

impl std::fmt::Debug for SparseCommitDirectory {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SparseCommitDirectory")
            .field("root", &self.root)
            .field("seats", &self.commits.len())
            .finish()
    }
}

impl SparseCommitDirectory {
    pub fn build(commits: Vec<BdlopCommitment>) -> Self {
        let leaves: Vec<Hash> = commits
            .iter()
            .enumerate()
            .map(|(s, c)| commit_leaf_hash(s as SparseSeat, c))
            .collect();
        let tree = Arc::new(MerkleTree::new(leaves).expect("n >= 4"));
        Self {
            root: tree.root(),
            commits,
            tree,
        }
    }

    pub fn open_seat(&self, seat: SparseSeat) -> Option<(BdlopCommitment, MerklePath)> {
        let c = self.commits.get(seat as usize)?.clone();
        Some((c, self.tree.path(seat)?))
    }

    pub fn commits(&self) -> &[BdlopCommitment] {
        &self.commits
    }
}

/// Public committee directory produced by a sparse key ceremony (`O(1)` per-validator on-chain
/// state and the `5,416`-byte `pqtr_sign::lattice::VerifyKey`).
#[derive(Clone, Debug)]
pub struct SparseLatticeCommittee {
    pub n: usize,
    pub f: usize,
    /// Dealers in the key ceremony's cut.
    pub qualified_count: usize,
    /// The dealer cap every norm bound of this committee is sized from.
    pub m_qual_max: usize,
    pub vk: VerifyKey,
    pub vk_digest: Hash,
    pub matrices: PublicMatrices,
    pub domain: NttShamirDomain,
    /// Norm cap on a partial signature's commitment opening `r_z`.
    pub bdlop_bound_sq: u64,
    pub key_commits: SparseCommitDirectory,
}

/// Public header of one sparse pre-dealt signing pool `pool`.
#[derive(Clone, Debug)]
pub struct SparseLatticePool {
    pub pool: u32,
    pub qualified_count: usize,
    pub w: Vec<Poly>,
    pub pool_commits: SparseCommitDirectory,
}

/// Long-term secret key share held by `seat`: `(s_i, r_{s,i})`.
#[derive(Clone)]
pub struct SparseSeatKeyShare {
    pub seat: SparseSeat,
    pub s_share: Vec<Poly>,
    r_s: Vec<Poly>,
}

impl Drop for SparseSeatKeyShare {
    fn drop(&mut self) {
        for p in self.s_share.iter_mut().chain(&mut self.r_s) {
            p.zeroize();
        }
    }
}

/// Single-use pool share held by `seat`: `(p_i, r_{p,i})`.
#[derive(Clone)]
pub struct SparsePoolSeatShare {
    pub pool: u32,
    pub seat: SparseSeat,
    pub p_share: Vec<Poly>,
    r_p: Vec<Poly>,
}

impl Drop for SparsePoolSeatShare {
    fn drop(&mut self) {
        for p in self.p_share.iter_mut().chain(&mut self.r_p) {
            p.zeroize();
        }
    }
}

/// One validator's post-decision partial signature: its `z` share, the short opening `r_z`, and
/// its two commitment leaves with `O(log n)` paths to the ceremony roots.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SparsePartialSignature {
    pub seat: SparseSeat,
    pub pool: u32,
    pub ctr: u32,
    pub c_tilde: Hash,
    pub z_share: Vec<Poly>,
    pub r_z: Vec<Poly>,
    pub key_commit: BdlopCommitment,
    pub key_commit_path: MerklePath,
    pub pool_commit: BdlopCommitment,
    pub pool_commit_path: MerklePath,
}

impl SparsePartialSignature {
    /// Wire size with `z` at `Q_BITS` per coefficient, `r_z` at 3 bytes, commitments at `Q_BITS`.
    pub fn wire_bytes(&self) -> usize {
        let poly = (D * Q_BITS as usize).div_ceil(8);
        4 + 4
            + 4
            + 32
            + L * poly
            + MR * D * 3
            + 2 * (K0 + L) * poly
            + 2 * 4
            + 32 * (self.key_commit_path.siblings.len() + self.pool_commit_path.siblings.len())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SparseBlameReason {
    WrongChallenge,
    BadKeyCommitPath,
    BadPoolCommitPath,
    RandomnessNormExceeded,
    /// `B_0 r_z != t_{0,p} + c t_{0,s}`.
    BindingMismatch,
    /// `B_1 r_z + z != t_{1,p} + c t_{1,s}`.
    ShareMismatch,
}

/// Standalone third-party attributable blame certificate against a validator submitting a
/// malformed partial signature.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SparseShareBlame {
    pub guilty: SparseSeat,
    pub pool: u32,
    pub reason: SparseBlameReason,
    pub partial: SparsePartialSignature,
}

impl SparseShareBlame {
    pub fn verify(
        &self,
        committee: &SparseLatticeCommittee,
        pool_pub: &SparseLatticePool,
        msg: &[u8],
    ) -> bool {
        if self.partial.seat != self.guilty || self.partial.pool != self.pool {
            return false;
        }
        match verify_sparse_partial(committee, pool_pub, msg, &self.partial) {
            Ok(()) => false,
            Err(r) => r == self.reason,
        }
    }
}

// ---- Aggregation and ceremony execution ----

fn check_cut_size(params: &CohortParams, have: usize) -> Result<(), SparseError> {
    if have < params.m_qual_min {
        return Err(SparseError::InsufficientQualifiedDealers {
            have,
            need: params.m_qual_min,
        });
    }
    if have > params.m_qual_max {
        return Err(SparseError::InvalidDealing);
    }
    Ok(())
}

/// Sum-only aggregation shared by the key and pool ceremonies. `rows[d] = (secret shares,
/// public shares, seeds)` of dealer `d`; `expand_r` turns one seed into that dealer's
/// commitment randomness for the seat.
#[allow(clippy::type_complexity)]
fn aggregate_rows(
    domain: &NttShamirDomain,
    matrices: &PublicMatrices,
    rows: &[(&[Vec<Poly>], &[Vec<Poly>], &[Hash])],
    expand_r: impl Fn(&Hash) -> Vec<Poly>,
) -> Result<
    (
        Vec<Poly>,
        Vec<Vec<Poly>>,
        Vec<Vec<Poly>>,
        SparseCommitDirectory,
    ),
    SparseError,
> {
    let n = domain.n;
    let basis_len = domain.f + 1;
    let mut secret_sum = vec![vec![ZERO_POLY; L]; n];
    let mut r_sum = vec![vec![ZERO_POLY; MR]; n];
    // Only the first `f + 1` seats open their summed public share.
    let mut public_basis = vec![vec![ZERO_POLY; K]; basis_len];

    for (secret, public, seeds) in rows {
        if secret.len() != n || public.len() != n || seeds.len() != n {
            return Err(SparseError::InvalidDealing);
        }
        for seat in 0..n {
            if secret[seat].len() != L || public[seat].len() != K {
                return Err(SparseError::InvalidDealing);
            }
            for l in 0..L {
                secret_sum[seat][l] = poly_add(&secret_sum[seat][l], &secret[seat][l]);
            }
            let mut r_d = expand_r(&seeds[seat]);
            for (acc, p) in r_sum[seat].iter_mut().zip(&r_d) {
                *acc = poly_add(acc, p);
            }
            for p in &mut r_d {
                p.zeroize();
            }
        }
        for seat in 0..basis_len {
            for k in 0..K {
                public_basis[seat][k] = poly_add(&public_basis[seat][k], &public[seat][k]);
            }
        }
    }

    let basis_seats: Vec<SparseSeat> = (0..basis_len as SparseSeat).collect();
    let lambdas = domain.lagrange_at_zero_fast(&basis_seats);
    let mut opened = vec![ZERO_POLY; K];
    for (seat, &lam) in lambdas.iter().enumerate() {
        let lam_f = ZQ.factor(lam);
        for k in 0..K {
            ZQ.mul_add_lazy(&mut opened[k], lam_f, &public_basis[seat][k]);
        }
    }
    for poly in &mut opened {
        ZQ.finish_lazy(poly);
    }

    let commits = (0..n)
        .map(|seat| bdlop_commit(matrices, &r_sum[seat], &secret_sum[seat]))
        .collect();
    Ok((
        opened,
        secret_sum,
        r_sum,
        SparseCommitDirectory::build(commits),
    ))
}

/// Run every credential's sortition, collect the winners' dealings in one validator view, and
/// return the honest proposer's cut with the dealings it selects, in cut order.
fn run_anon_dealers<T>(
    beacon: &Hash,
    roster: &AnonRoster,
    credentials: &[AnonDealerCredential],
    guards: &mut [TicketGuard],
    params: &CohortParams,
    deal: impl Fn(&Hash) -> T,
    header_of: impl Fn(&T) -> Hash,
) -> Result<(RankedCut, Vec<T>), SparseError> {
    if guards.len() != credentials.len() {
        return Err(SparseError::InvalidCommittee);
    }
    let mut view = TicketView::new(roster.clone(), *beacon, *params);
    let mut dealt: BTreeMap<u32, T> = BTreeMap::new();
    for (cred, guard) in credentials.iter().zip(guards) {
        if let Some((ticket, dealing)) =
            cred.try_deal_zero_erasure(guard, beacon, params, |seed| {
                let d = deal(seed);
                (header_of(&d), d)
            })?
        {
            view.observe(CutEntry {
                header_digest: header_of(&dealing),
                ticket,
            })?;
            dealt.insert(cred.anon_slot, dealing);
        }
    }
    let cut = view.propose_cut()?;
    let dealings = cut
        .entries()
        .iter()
        .map(|e| dealt.remove(&e.slot()).ok_or(SparseError::InvalidDealing))
        .collect::<Result<Vec<_>, _>>()?;
    Ok((cut, dealings))
}

/// Execute an anonymous zero-erasure committee master-key ceremony across `n` seats
/// (`n = 4 ..= 196,608`): winning credentials deal, one validator view orders the tickets, and the
/// cut it proposes is aggregated. Returns the cut so that validators can vote on it.
pub fn deal_sparse_committee_anon(
    n: usize,
    rho_a: Hash,
    beacon: &Hash,
    roster: &AnonRoster,
    credentials: &[AnonDealerCredential],
    guards: &mut [TicketGuard],
    params: &CohortParams,
) -> Result<(SparseLatticeCommittee, Vec<SparseSeatKeyShare>, RankedCut), SparseError> {
    let domain = NttShamirDomain::new(n)?;
    let matrices = PublicMatrices::expand(&rho_a);
    let (cut, dealings) = run_anon_dealers(
        beacon,
        roster,
        credentials,
        guards,
        params,
        |seed| SparseKeyDealing::deal(&domain, &matrices, seed),
        |d| d.header_digest,
    )?;
    let (committee, shares) =
        aggregate_key_dealings(domain, matrices, rho_a, params, &cut, &dealings)?;
    Ok((committee, shares, cut))
}

/// Aggregate the key dealings of `cut` (in cut order) by sum-only basis interpolation of
/// `b = B(0)`. Every dealing must hash to the header its ticket signed.
pub fn aggregate_key_dealings(
    domain: NttShamirDomain,
    matrices: PublicMatrices,
    rho_a: Hash,
    params: &CohortParams,
    cut: &RankedCut,
    dealings: &[SparseKeyDealing],
) -> Result<(SparseLatticeCommittee, Vec<SparseSeatKeyShare>), SparseError> {
    check_cut_size(params, dealings.len())?;
    if cut.len() != dealings.len() {
        return Err(SparseError::InvalidDealing);
    }
    for (entry, d) in cut.entries().iter().zip(dealings) {
        if entry.entry().header_digest != d.header_digest
            || !dealing_matches_header(
                KEY_ENV_TAG,
                &[],
                &d.header_digest,
                &d.s_shares,
                &d.b_shares,
                &d.bdlop_seeds,
            )
        {
            return Err(SparseError::InvalidDealing);
        }
    }
    let rows: Vec<_> = dealings
        .iter()
        .map(|d| (&d.s_shares[..], &d.b_shares[..], &d.bdlop_seeds[..]))
        .collect();
    let (b, s_sum, r_sum, key_commits) = aggregate_rows(&domain, &matrices, &rows, |seed| {
        sample_cbd2_vec(b"pqtr/sparse/v1/pool-bdlop-rs", &[seed], MR)
    })?;

    let vk = VerifyKey {
        rho_a,
        norm_bound_sq: signature_norm_bound_sq(params.m_qual_max),
        b,
    };
    let vk_digest = vk.digest();
    let shares = s_sum
        .into_iter()
        .zip(r_sum)
        .enumerate()
        .map(|(seat, (s_share, r_s))| SparseSeatKeyShare {
            seat: seat as SparseSeat,
            s_share,
            r_s,
        })
        .collect();

    Ok((
        SparseLatticeCommittee {
            n: domain.n,
            f: domain.f,
            qualified_count: dealings.len(),
            m_qual_max: params.m_qual_max,
            vk,
            vk_digest,
            matrices,
            domain,
            bdlop_bound_sq: bdlop_norm_bound_sq(params.m_qual_max),
            key_commits,
        },
        shares,
    ))
}

/// Execute an anonymous zero-erasure pool ceremony for `pool`.
pub fn deal_sparse_pool_anon(
    committee: &SparseLatticeCommittee,
    pool: u32,
    beacon: &Hash,
    roster: &AnonRoster,
    credentials: &[AnonDealerCredential],
    guards: &mut [TicketGuard],
    params: &CohortParams,
) -> Result<(SparseLatticePool, Vec<SparsePoolSeatShare>, RankedCut), SparseError> {
    let (cut, dealings) = run_anon_dealers(
        beacon,
        roster,
        credentials,
        guards,
        params,
        |seed| SparsePoolDealing::deal(&committee.domain, &committee.matrices, pool, seed),
        |d| d.header_digest,
    )?;
    let (pool_pub, shares) = aggregate_pool_dealings(committee, pool, params, &cut, &dealings)?;
    Ok((pool_pub, shares, cut))
}

/// Aggregate the pool dealings of `cut` (in cut order) by sum-only basis opening of `w = W(0)`.
/// The whole cut is used: the committee's norm bounds are sized from `m_qual_max`, which `params`
/// must share with the key ceremony.
pub fn aggregate_pool_dealings(
    committee: &SparseLatticeCommittee,
    pool: u32,
    params: &CohortParams,
    cut: &RankedCut,
    dealings: &[SparsePoolDealing],
) -> Result<(SparseLatticePool, Vec<SparsePoolSeatShare>), SparseError> {
    if params.m_qual_max != committee.m_qual_max {
        return Err(SparseError::InvalidCommittee);
    }
    check_cut_size(params, dealings.len())?;
    if cut.len() != dealings.len() {
        return Err(SparseError::InvalidDealing);
    }
    let p_bytes = pool.to_le_bytes();
    for (entry, d) in cut.entries().iter().zip(dealings) {
        if d.pool != pool
            || entry.entry().header_digest != d.header_digest
            || !dealing_matches_header(
                POOL_ENV_TAG,
                &p_bytes,
                &d.header_digest,
                &d.p_shares,
                &d.w_shares,
                &d.bdlop_seeds,
            )
        {
            return Err(SparseError::InvalidDealing);
        }
    }
    let rows: Vec<_> = dealings
        .iter()
        .map(|d| (&d.p_shares[..], &d.w_shares[..], &d.bdlop_seeds[..]))
        .collect();
    let (w, p_sum, r_sum, pool_commits) =
        aggregate_rows(&committee.domain, &committee.matrices, &rows, |seed| {
            sample_wide_mask_vec(b"pqtr/sparse/v1/pool-bdlop-rp", &[seed], MR)
        })?;

    let shares = p_sum
        .into_iter()
        .zip(r_sum)
        .enumerate()
        .map(|(seat, (p_share, r_p))| SparsePoolSeatShare {
            pool,
            seat: seat as SparseSeat,
            p_share,
            r_p,
        })
        .collect();

    Ok((
        SparseLatticePool {
            pool,
            qualified_count: dealings.len(),
            w,
            pool_commits,
        },
        shares,
    ))
}

// ---- Partial signing, attributable blame, and threshold combination ----

/// Emit seat `key.seat`'s post-decision partial signature for `msg`, consuming `pool_share`.
pub fn sign_sparse_partial(
    committee: &SparseLatticeCommittee,
    pool_pub: &SparseLatticePool,
    key: &SparseSeatKeyShare,
    pool_share: SparsePoolSeatShare,
    msg: &[u8],
) -> Result<SparsePartialSignature, SparseError> {
    if key.seat != pool_share.seat || (key.seat as usize) >= committee.n {
        return Err(SparseError::InvalidCommittee);
    }
    if pool_share.pool != pool_pub.pool {
        return Err(SparseError::InvalidDealing);
    }
    let (ctr, c_tilde, c_poly) =
        derive_challenge(&committee.vk_digest, pool_pub.pool, &pool_pub.w, msg);
    let z_share = vec_add(
        &pool_share.p_share,
        &scalar_vec_coeff(&c_poly, &key.s_share),
    );
    let r_z = vec_add(&pool_share.r_p, &scalar_vec_coeff(&c_poly, &key.r_s));
    drop(pool_share);

    let (key_commit, key_commit_path) = committee
        .key_commits
        .open_seat(key.seat)
        .ok_or(SparseError::InvalidCommitment)?;
    let (pool_commit, pool_commit_path) = pool_pub
        .pool_commits
        .open_seat(key.seat)
        .ok_or(SparseError::InvalidCommitment)?;

    Ok(SparsePartialSignature {
        seat: key.seat,
        pool: pool_pub.pool,
        ctr,
        c_tilde,
        z_share,
        r_z,
        key_commit,
        key_commit_path,
        pool_commit,
        pool_commit_path,
    })
}

/// Verify one validator's [`SparsePartialSignature`] against the two 32-byte commitment roots:
/// `O(log n)` hashes, a norm check on `r_z`, and the two BDLOP opening equations
/// `B_0 r_z = t_{0,p} + c t_{0,s}` and `B_1 r_z + z = t_{1,p} + c t_{1,s}`.
pub fn verify_sparse_partial(
    committee: &SparseLatticeCommittee,
    pool_pub: &SparseLatticePool,
    msg: &[u8],
    partial: &SparsePartialSignature,
) -> Result<(), SparseBlameReason> {
    let well_formed = |c: &BdlopCommitment| c.t0.len() == K0 && c.t1.len() == L;
    if (partial.seat as usize) >= committee.n
        || partial.pool != pool_pub.pool
        || partial.z_share.len() != L
        || partial.r_z.len() != MR
    {
        return Err(SparseBlameReason::WrongChallenge);
    }
    let (want_ctr, want_tilde, c_poly) =
        derive_challenge(&committee.vk_digest, pool_pub.pool, &pool_pub.w, msg);
    if partial.ctr != want_ctr || partial.c_tilde.ct_eq(&want_tilde).unwrap_u8() == 0 {
        return Err(SparseBlameReason::WrongChallenge);
    }

    let n32 = committee.n as u32;
    if !well_formed(&partial.key_commit)
        || partial.key_commit_path.index != partial.seat
        || !partial.key_commit_path.verify(
            &committee.key_commits.root,
            n32,
            commit_leaf_hash(partial.seat, &partial.key_commit),
        )
    {
        return Err(SparseBlameReason::BadKeyCommitPath);
    }
    if !well_formed(&partial.pool_commit)
        || partial.pool_commit_path.index != partial.seat
        || !partial.pool_commit_path.verify(
            &pool_pub.pool_commits.root,
            n32,
            commit_leaf_hash(partial.seat, &partial.pool_commit),
        )
    {
        return Err(SparseBlameReason::BadPoolCommitPath);
    }

    if max_abs(&partial.r_z) > B_INF || norm2_sq(&partial.r_z) > committee.bdlop_bound_sq {
        return Err(SparseBlameReason::RandomnessNormExceeded);
    }
    let (c_s, c_p) = (&partial.key_commit, &partial.pool_commit);
    let lhs_t0 = mat_vec_coeff(&committee.matrices.b0_hat, &partial.r_z);
    if lhs_t0 != vec_add(&c_p.t0, &scalar_vec_coeff(&c_poly, &c_s.t0)) {
        return Err(SparseBlameReason::BindingMismatch);
    }
    let lhs_t1 = vec_add(
        &mat_vec_coeff(&committee.matrices.b1_hat, &partial.r_z),
        &partial.z_share,
    );
    if lhs_t1 != vec_add(&c_p.t1, &scalar_vec_coeff(&c_poly, &c_s.t1)) {
        return Err(SparseBlameReason::ShareMismatch);
    }
    Ok(())
}

/// Combine `f + 1` valid [`SparsePartialSignature`]s using `O(k log^2 k)` fast Lagrange
/// interpolation into a compact `9,256`-byte `pqtr_sign::lattice::ThresholdSignature` verified by
/// unmodified `pqtr_sign::lattice::verify`, emitting standalone [`SparseShareBlame`] evidence for
/// every malformed partial signature.
pub fn combine_sparse(
    committee: &SparseLatticeCommittee,
    pool_pub: &SparseLatticePool,
    msg: &[u8],
    partials: &[SparsePartialSignature],
) -> (
    Result<ThresholdSignature, SparseError>,
    Vec<SparseShareBlame>,
) {
    let need = committee.f + 1;
    let mut valid: BTreeMap<SparseSeat, &SparsePartialSignature> = BTreeMap::new();
    let mut blames = Vec::new();

    for p in partials {
        if p.pool != pool_pub.pool || (p.seat as usize) >= committee.n {
            continue;
        }
        if valid.contains_key(&p.seat) {
            continue;
        }
        match verify_sparse_partial(committee, pool_pub, msg, p) {
            Ok(()) => {
                valid.insert(p.seat, p);
            }
            Err(reason) => {
                blames.push(SparseShareBlame {
                    guilty: p.seat,
                    pool: pool_pub.pool,
                    reason,
                    partial: p.clone(),
                });
            }
        }
    }

    if valid.len() < need {
        return (
            Err(SparseError::InsufficientShares {
                valid: valid.len(),
                need,
            }),
            blames,
        );
    }

    let chosen_seats: Vec<SparseSeat> = valid.keys().copied().take(need).collect();
    let first = valid[&chosen_seats[0]];
    let ctr = first.ctr;
    let c_tilde = first.c_tilde;
    let c_poly = signed_to_poly(&expand_challenge_signed(&c_tilde));

    let lambdas = committee.domain.lagrange_at_zero_fast(&chosen_seats);
    let mut z = vec![ZERO_POLY; L];
    for (&seat, &lam) in chosen_seats.iter().zip(&lambdas) {
        let lam_f = ZQ.factor(lam);
        let z_i = &valid[&seat].z_share;
        for l_idx in 0..L {
            ZQ.mul_add_lazy(&mut z[l_idx], lam_f, &z_i[l_idx]);
        }
    }
    for poly in &mut z {
        ZQ.finish_lazy(poly);
    }

    let c_b = scalar_vec_coeff(&c_poly, &committee.vk.b);
    let w_plus_cb = vec_add(&pool_pub.w, &c_b);
    let a_z = mat_vec_coeff(&committee.matrices.a_hat, &z);
    let z_prime = vec_sub(&w_plus_cb, &a_z);

    if max_abs(&z) > B_INF
        || max_abs(&z_prime) > B_INF
        || norm2_sq(&z).saturating_add(norm2_sq(&z_prime)) > committee.vk.norm_bound_sq
    {
        return (Err(SparseError::NormBoundExceeded), blames);
    }

    (
        Ok(ThresholdSignature {
            pool: pool_pub.pool,
            ctr,
            c_tilde,
            z,
            z_prime,
        }),
        blames,
    )
}

// ---- Drop-in bridge into `pqtr_sign::lattice` (`n <= 16,384`) ----

impl SparseLatticeCommittee {
    /// Materialize the drop-in `pqtr_sign::lattice::{CommitteePublic, SeatKeyShare}` structs with
    /// the full commitment directory, for `n <= 16,384`.
    pub fn to_sign_bdlop(
        &self,
        shares: &[SparseSeatKeyShare],
    ) -> Result<(CommitteePublic, Vec<SeatKeyShare>), SparseError> {
        if self.n > (1 << 14) || shares.len() != self.n {
            return Err(SparseError::LegacySeatOverflow);
        }
        let sign_domain = ShamirDomain::new(self.n).map_err(|e: SignError| SparseError::Sign(e))?;
        let seat_keys = shares
            .iter()
            .map(|sh| SeatKeyShare {
                seat: sh.seat as Seat,
                s_share: sh.s_share.clone(),
                r_s: sh.r_s.clone(),
            })
            .collect();
        Ok((
            CommitteePublic {
                n: self.n,
                f: self.f,
                qualified_dealers: (0..self.qualified_count as Seat).collect(),
                vk: self.vk.clone(),
                vk_digest: self.vk_digest,
                matrices: self.matrices.clone(),
                domain: sign_domain,
                seat_commits: self.key_commits.commits().to_vec(),
                bdlop_bound_sq: self.bdlop_bound_sq,
            },
            seat_keys,
        ))
    }
}

impl SparseLatticePool {
    /// Materialize drop-in `pqtr_sign::lattice::{PoolPublic, PoolSeatShare}` structs for `n <= 16,384`.
    pub fn to_sign_bdlop(
        &self,
        committee: &SparseLatticeCommittee,
        shares: &[SparsePoolSeatShare],
    ) -> Result<(PoolPublic, Vec<PoolSeatShare>), SparseError> {
        if committee.n > (1 << 14) || shares.len() != committee.n {
            return Err(SparseError::LegacySeatOverflow);
        }
        let pool_shares = shares
            .iter()
            .map(|sh| PoolSeatShare {
                pool: self.pool,
                seat: sh.seat as Seat,
                p_share: sh.p_share.clone(),
                r_p: sh.r_p.clone(),
            })
            .collect();
        Ok((
            PoolPublic {
                pool: self.pool,
                w: self.w.clone(),
                seat_commits: self.pool_commits.commits().to_vec(),
            },
            pool_shares,
        ))
    }
}

// ---- Exact per-validator wire-byte model (`SparsePoolByteModel`) ----

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct SparsePoolByteModel {
    pub n: usize,
    pub f: usize,
    pub expected_dealers: f64,
    pub m_qual_min: usize,
    pub m_qual_max: usize,
    /// Packed bytes of one `(secret share, public share, seed)` envelope from 1 dealer to 1 seat.
    pub envelope_bytes_per_dealer: usize,
    /// On-chain ticket + header root bytes per dealer (`AnonSignedTicket` + 32-byte dealing root).
    pub header_bytes_per_dealer: usize,
    /// Average incoming envelope bytes per validator per pool (`expected_dealers * envelope_bytes`).
    pub sparse_incoming_bytes_per_validator: f64,
    /// Average outgoing dealing bytes per validator per pool (`(expected_dealers / n) * n * envelope`).
    pub sparse_outgoing_bytes_per_validator: f64,
    /// On-chain headers + `w` + 32-byte commitment root downloaded per validator per pool.
    pub sparse_chain_bytes_per_validator: f64,
    /// Total per-validator bytes per pool in `SparseLatticePool`.
    pub sparse_total_bytes_per_validator: f64,
    /// Bytes of one partial signature with its two commitment openings.
    pub partial_signature_bytes: usize,
    /// Dense `(2f + 1)`-dealer `pqtr-sign` incoming + commitment broadcast bytes per validator.
    pub dense_sign_bytes_per_validator: usize,
    /// Linear-extrapolated dense C1 (`470.5 MiB` at `n = 2,000`) bytes per validator per pool.
    pub dense_c1_bytes_per_validator: f64,
}

impl SparsePoolByteModel {
    pub fn analyze(n: usize, target_sec_bits: u32) -> Result<Self, SparseError> {
        let f = (n - 1) / 3;
        let cp = crate::sortition::cohort_params(n, f, target_sec_bits)?;
        // One R_q poly at 28 bits = 896 bytes. An envelope carries L + K = 12 polys + a 32 B seed.
        let poly_bytes = (D * Q_BITS as usize).div_ceil(8);
        let envelope_bytes_per_dealer = DEAL_DIM * poly_bytes + 32;
        let merkle_depth = (n as u64 - 1).checked_ilog2().map_or(0, |k| k + 1) as usize;
        let header_bytes_per_dealer = anon_ticket_wire_bytes(merkle_depth) + 32;

        let sparse_in = cp.expected_dealers * (envelope_bytes_per_dealer as f64);
        let sparse_out = sparse_in;
        let w_and_commit_root = K * poly_bytes + 32;
        let sparse_chain =
            cp.expected_dealers * (header_bytes_per_dealer as f64) + (w_and_commit_root as f64);
        let sparse_total = sparse_in + sparse_chain;
        let partial_signature_bytes = 4
            + 4
            + 4
            + 32
            + L * poly_bytes
            + MR * D * 3
            + 2 * (K0 + L) * poly_bytes
            + 2 * (4 + 32 * merkle_depth);

        // Dense (2f + 1)-dealer lattice pool: (2f + 1) incoming shares + n seat commitments (10 polys each).
        let dense_dealers = 2 * f + 1;
        let dense_sign_bytes_per_validator =
            dense_dealers * (L * poly_bytes + 32) + n * ((K0 + L) * poly_bytes) + K * poly_bytes;

        // Measured C1 v2 baseline: 470.5 MiB/validator/pool at n = 2,000, scaling linearly in n.
        let dense_c1_bytes_per_validator = (470.5 * 1024.0 * 1024.0) * (n as f64 / 2000.0);

        Ok(Self {
            n,
            f,
            expected_dealers: cp.expected_dealers,
            m_qual_min: cp.m_qual_min,
            m_qual_max: cp.m_qual_max,
            envelope_bytes_per_dealer,
            header_bytes_per_dealer,
            sparse_incoming_bytes_per_validator: sparse_in,
            sparse_outgoing_bytes_per_validator: sparse_out,
            sparse_chain_bytes_per_validator: sparse_chain,
            sparse_total_bytes_per_validator: sparse_total,
            partial_signature_bytes,
            dense_sign_bytes_per_validator,
            dense_c1_bytes_per_validator,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sortition::{AnonTicketSecret, ShuffledTicketBoard, simulate_ticket_shuffle};
    use pqtr_sign::lattice::{SeatSigner, combine as sign_combine, verify as sign_verify};

    struct MemDurable(Vec<u8>);
    impl pqtr_core::durable::Durable for MemDurable {
        fn persist(&mut self, state: &[u8]) -> std::io::Result<()> {
            self.0.clear();
            self.0.extend_from_slice(state);
            Ok(())
        }
    }

    fn anon_setup(n: usize, batch: u32, tag: u8) -> (AnonRoster, Vec<AnonDealerCredential>) {
        let perm: Vec<u32> = (0..n as u32).map(|i| (i * 5 + 3) % (n as u32)).collect();
        let secrets: Vec<AnonTicketSecret> = (0..n)
            .map(|seat| AnonTicketSecret::derive(&keccak(&[&[tag, seat as u8]]), batch))
            .collect();
        let leaves: Vec<Hash> = secrets.iter().map(|s| s.leaf()).collect();
        let board =
            ShuffledTicketBoard::new(batch, simulate_ticket_shuffle(&leaves, &perm).unwrap())
                .unwrap();
        let creds = secrets.iter().map(|s| board.claim(s).unwrap()).collect();
        (board.roster(), creds)
    }

    /// Key ceremony whose cut is squeezed to `key_cut` dealers, followed by a pool on the full
    /// cut: the regression for pools being truncated to the key ceremony's dealer count.
    fn committee_and_pool(
        n: usize,
        key_cut: usize,
    ) -> (
        CohortParams,
        SparseLatticeCommittee,
        Vec<SparseSeatKeyShare>,
        SparseLatticePool,
        Vec<SparsePoolSeatShare>,
    ) {
        let f = (n - 1) / 3;
        let cp = crate::sortition::cohort_params(n, f, 32).unwrap();
        assert!(key_cut >= cp.m_qual_min && key_cut <= cp.m_qual_max);
        let (roster_k, creds_k) = anon_setup(n, 0, 0x31);
        // A key ceremony in which only `key_cut` winners showed up.
        let mut guards_k = vec![TicketGuard::fresh(); key_cut];
        let (committee, key_shares, key_cut_out) = deal_sparse_committee_anon(
            n,
            [0x42; 32],
            &[0xaa; 32],
            &roster_k,
            &creds_k[..key_cut],
            &mut guards_k,
            &cp,
        )
        .unwrap();
        assert_eq!(committee.qualified_count, key_cut);
        assert!(
            key_cut_out
                .entries()
                .windows(2)
                .all(|w| w[0].rank() < w[1].rank())
        );
        let (roster_p, creds_p) = anon_setup(n, 1, 0x32);
        let mut guards_p = vec![TicketGuard::fresh(); n];
        let (pool_pub, pool_shares, _) = deal_sparse_pool_anon(
            &committee,
            9,
            &[0xbb; 32],
            &roster_p,
            &creds_p,
            &mut guards_p,
            &cp,
        )
        .unwrap();
        (cp, committee, key_shares, pool_pub, pool_shares)
    }

    #[test]
    fn sparse_anon_zero_erasure_pool_signs_verifies_blames_and_bridges_to_pqtr_sign() {
        let n = 16usize;
        let f = (n - 1) / 3;
        // The key ceremony lands exactly on the floor; the pool keeps every dealer of its own cut.
        let cp_probe = crate::sortition::cohort_params(n, f, 32).unwrap();
        let (cp, committee, key_shares, pool_pub, pool_shares) =
            committee_and_pool(n, cp_probe.m_qual_min);
        assert_eq!(committee.vk.encode().len(), VerifyKey::WIRE_LEN);
        assert!(pool_pub.qualified_count > committee.qualified_count);
        assert!(pool_pub.qualified_count <= cp.m_qual_max);
        // Norm bounds come from the cap, not from either ceremony's turnout.
        assert_eq!(
            committee.vk.norm_bound_sq,
            signature_norm_bound_sq(cp.m_qual_max)
        );
        assert_eq!(committee.bdlop_bound_sq, bdlop_norm_bound_sq(cp.m_qual_max));

        let msg = b"sparse zero-erasure consensus decision at height 1048576";
        let mut partials = Vec::new();
        for seat in 0..=f + 1 {
            partials.push(
                sign_sparse_partial(
                    &committee,
                    &pool_pub,
                    &key_shares[seat],
                    pool_shares[seat].clone(),
                    msg,
                )
                .unwrap(),
            );
        }
        let honest = partials[1].clone();
        assert_eq!(
            verify_sparse_partial(&committee, &pool_pub, msg, &honest),
            Ok(())
        );
        assert_eq!(
            honest.wire_bytes(),
            SparsePoolByteModel::analyze(n, 32)
                .unwrap()
                .partial_signature_bytes
        );
        let check =
            |p: &SparsePartialSignature| verify_sparse_partial(&committee, &pool_pub, msg, p);

        // Seat 0 shifts one coefficient of its z share by 1.
        partials[0].z_share[0][13] = ZQ.add(partials[0].z_share[0][13], 1);
        assert_eq!(check(&partials[0]), Err(SparseBlameReason::ShareMismatch));

        // The share cannot be moved by re-opening the commitment: any change to `r_z` breaks
        // the binding row, and a prover that also swaps in commitments it built for its forged
        // share no longer opens the committed leaves.
        let mut moved_r = honest.clone();
        moved_r.r_z[2][7] = ZQ.add(moved_r.r_z[2][7], 1);
        assert_eq!(check(&moved_r), Err(SparseBlameReason::BindingMismatch));
        let mut forged = honest.clone();
        forged.z_share[3][0] = ZQ.add(forged.z_share[3][0], 5);
        forged.pool_commit.t1[3][0] = ZQ.add(forged.pool_commit.t1[3][0], 5);
        assert_eq!(check(&forged), Err(SparseBlameReason::BadPoolCommitPath));
        let mut forged_key = honest.clone();
        forged_key.key_commit.t0[0][0] = ZQ.add(forged_key.key_commit.t0[0][0], 1);
        assert_eq!(check(&forged_key), Err(SparseBlameReason::BadKeyCommitPath));
        // Another seat's valid opening does not transfer.
        let mut borrowed = honest.clone();
        borrowed.seat = 2;
        assert_eq!(check(&borrowed), Err(SparseBlameReason::BadKeyCommitPath));
        // An opening with large randomness is refused before the equations are looked at.
        let mut wide = honest.clone();
        wide.r_z[0][0] = from_signed(B_INF as i64 + 1);
        assert_eq!(check(&wide), Err(SparseBlameReason::RandomnessNormExceeded));
        let mut wrong_chal = honest.clone();
        wrong_chal.c_tilde[0] ^= 1;
        assert_eq!(check(&wrong_chal), Err(SparseBlameReason::WrongChallenge));
        let mut bad_ppath = honest.clone();
        bad_ppath.pool_commit_path.siblings[0][0] ^= 1;
        assert_eq!(check(&bad_ppath), Err(SparseBlameReason::BadPoolCommitPath));

        let (insuff_res, _) = combine_sparse(&committee, &pool_pub, msg, &partials[..f]);
        assert!(matches!(
            insuff_res,
            Err(SparseError::InsufficientShares { .. })
        ));

        let (sig_res, blames) = combine_sparse(&committee, &pool_pub, msg, &partials);
        assert_eq!(blames.len(), 1);
        assert_eq!(blames[0].guilty, 0);
        assert_eq!(blames[0].reason, SparseBlameReason::ShareMismatch);
        assert!(blames[0].verify(&committee, &pool_pub, msg));
        // A blame naming the wrong reason, or an honest partial, is not evidence.
        let mut wrong_reason = blames[0].clone();
        wrong_reason.reason = SparseBlameReason::BindingMismatch;
        assert!(!wrong_reason.verify(&committee, &pool_pub, msg));
        let framed = SparseShareBlame {
            guilty: 1,
            pool: pool_pub.pool,
            reason: SparseBlameReason::ShareMismatch,
            partial: honest.clone(),
        };
        assert!(!framed.verify(&committee, &pool_pub, msg));

        let sig = sig_res.unwrap();
        assert_eq!(sig.encode().unwrap().len(), ThresholdSignature::WIRE_LEN);
        // The unmodified external verifier of `pqtr-sign::lattice` accepts the sparse signature.
        assert!(sign_verify(&committee.vk, msg, &sig));
        assert!(!sign_verify(&committee.vk, b"tampered", &sig));

        // The drop-in bridge into `pqtr_sign::lattice::SeatSigner` + `combine` signs under the
        // same verify key from the same shares and commitments.
        let (sign_com, sign_keys) = committee.to_sign_bdlop(&key_shares).unwrap();
        let (sign_pool, sign_pshares) = pool_pub.to_sign_bdlop(&committee, &pool_shares).unwrap();
        let mut bdlop_partials = Vec::new();
        for seat in 0..=f {
            let mut store = MemDurable(Vec::new());
            let mut signer = SeatSigner::new(
                sign_keys[seat].clone(),
                sign_com.vk_digest,
                [sign_pshares[seat].clone()],
                &mut store,
            )
            .unwrap();
            bdlop_partials.push(signer.sign_decided(&sign_pool, msg, &mut store).unwrap());
        }
        let (bdlop_sig, bdlop_blames) = sign_combine(&sign_com, &sign_pool, msg, &bdlop_partials);
        assert!(bdlop_blames.is_empty());
        assert!(sign_verify(&committee.vk, msg, &bdlop_sig.unwrap()));
    }

    #[test]
    fn dealings_are_bound_to_their_signed_header_and_cuts_are_size_checked() {
        let n = 16usize;
        let f = (n - 1) / 3;
        let cp = crate::sortition::cohort_params(n, f, 32).unwrap();
        let domain = NttShamirDomain::new(n).unwrap();
        let matrices = PublicMatrices::expand(&[0x42; 32]);

        // Each seat checks its own envelope against the header the dealer's ticket signs.
        let dealing = SparseKeyDealing::deal(&domain, &matrices, &[7; 32]);
        let env = dealing.envelope(5).unwrap();
        assert!(SparseKeyDealing::verify_envelope(
            &dealing.header_digest,
            n,
            &env
        ));
        let mut wrong_share = env.clone();
        wrong_share.secret_share[0][0] = ZQ.add(wrong_share.secret_share[0][0], 1);
        assert!(!SparseKeyDealing::verify_envelope(
            &dealing.header_digest,
            n,
            &wrong_share
        ));
        let mut wrong_seed = env.clone();
        wrong_seed.bdlop_seed[0] ^= 1;
        assert!(!SparseKeyDealing::verify_envelope(
            &dealing.header_digest,
            n,
            &wrong_seed
        ));
        let mut wrong_seat = env.clone();
        wrong_seat.seat = 6;
        assert!(!SparseKeyDealing::verify_envelope(
            &dealing.header_digest,
            n,
            &wrong_seat
        ));
        assert!(dealing.envelope(n as SparseSeat).is_none());
        // A pool envelope is bound to its pool id and does not pass as a key envelope.
        let pool_dealing = SparsePoolDealing::deal(&domain, &matrices, 9, &[7; 32]);
        let penv = pool_dealing.envelope(5).unwrap();
        assert!(SparsePoolDealing::verify_envelope(
            &pool_dealing.header_digest,
            n,
            9,
            &penv
        ));
        assert!(!SparsePoolDealing::verify_envelope(
            &pool_dealing.header_digest,
            n,
            10,
            &penv
        ));
        assert!(!SparseKeyDealing::verify_envelope(
            &pool_dealing.header_digest,
            n,
            &penv
        ));

        // The f + 1 basis seats' summed public shares interpolate to sum_d (A s_d + e_d): the
        // public key the ceremony publishes is the one the dealers' secrets define.
        let (roster, creds) = anon_setup(n, 0, 0x31);
        let mut guards = vec![TicketGuard::fresh(); n];
        let (cut, mut dealings) = run_anon_dealers(
            &[0xaa; 32],
            &roster,
            &creds,
            &mut guards,
            &cp,
            |seed| SparseKeyDealing::deal(&domain, &matrices, seed),
            |d| d.header_digest,
        )
        .unwrap();
        let mut want_b = vec![ZERO_POLY; K];
        for e in cut.entries() {
            let cred = creds.iter().find(|c| c.anon_slot == e.slot()).unwrap();
            let se = sample_cbd2_vec(
                b"pqtr/sparse/v1/pool-key-se",
                &[cred.persistent_deal_seed()],
                L + K,
            );
            want_b = vec_add(
                &want_b,
                &vec_add(&mat_vec_coeff(&matrices.a_hat, &se[..L]), &se[L..]),
            );
        }
        let (committee, _) = aggregate_key_dealings(
            domain.clone(),
            matrices.clone(),
            [0x42; 32],
            &cp,
            &cut,
            &dealings,
        )
        .unwrap();
        assert_eq!(committee.vk.b, want_b);

        // A dealing altered after its header was signed is refused, as is a reordered cut.
        let original = dealings[0].s_shares[3][0][0];
        dealings[0].s_shares[3][0][0] = ZQ.add(original, 1);
        assert_eq!(
            aggregate_key_dealings(
                domain.clone(),
                matrices.clone(),
                [0x42; 32],
                &cp,
                &cut,
                &dealings
            )
            .err(),
            Some(SparseError::InvalidDealing)
        );
        dealings[0].s_shares[3][0][0] = original;
        dealings.swap(0, 1);
        assert_eq!(
            aggregate_key_dealings(
                domain.clone(),
                matrices.clone(),
                [0x42; 32],
                &cp,
                &cut,
                &dealings
            )
            .err(),
            Some(SparseError::InvalidDealing)
        );
        dealings.swap(0, 1);
        // A pool whose parameters carry another cap than the committee's is refused: the verify
        // key's norm bound would not cover it.
        let mut other_cap = cp;
        other_cap.m_qual_max -= 1;
        let (roster_p, creds_p) = anon_setup(n, 1, 0x32);
        assert_eq!(
            deal_sparse_pool_anon(
                &committee,
                9,
                &[0xbb; 32],
                &roster_p,
                &creds_p,
                &mut vec![TicketGuard::fresh(); n],
                &other_cap,
            )
            .err(),
            Some(SparseError::InvalidCommittee)
        );
        // Too few winners: the ceremony reports the floor it missed.
        assert!(matches!(
            deal_sparse_committee_anon(
                n,
                [0x42; 32],
                &[0xaa; 32],
                &roster,
                &creds[..cp.m_qual_min - 1],
                &mut vec![TicketGuard::fresh(); cp.m_qual_min - 1],
                &cp,
            ),
            Err(SparseError::InsufficientQualifiedDealers { .. })
        ));
    }

    #[test]
    fn byte_model_stays_flat_in_n() {
        let bm4k = SparsePoolByteModel::analyze(4_096, 128).unwrap();
        let bm100k = SparsePoolByteModel::analyze(100_000, 128).unwrap();
        assert_eq!(bm100k.envelope_bytes_per_dealer, 12 * 896 + 32);
        assert_eq!(
            bm100k.header_bytes_per_dealer,
            4 + 4 + 32 + 32 + 4 + 32 * 17 + 1_184 + 32
        );
        assert!(bm4k.sparse_total_bytes_per_validator < bm4k.dense_sign_bytes_per_validator as f64);
        assert!(
            bm100k.sparse_total_bytes_per_validator * 100.0
                < bm100k.dense_sign_bytes_per_validator as f64
        );
        // Sparse per-validator cost stays within 1.25x between n = 4,096 and n = 100,000.
        assert!(
            bm100k.sparse_total_bytes_per_validator < bm4k.sparse_total_bytes_per_validator * 1.25
        );
    }
}
