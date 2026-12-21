//! One dealing session: every dealer of the session shares short secrets with V3S proofs, and
//! complaints settle which dealers are qualified (spec §4 steps 2-3, §5 steps 2-3).
//!
//! Rounds, all on an authenticated broadcast channel except the envelopes:
//! 1. Dealer `j` broadcasts a signed [`DealHeader`]: the V3S proofs and the root of a Merkle tree
//!    whose `i`-th leaf commits to the envelope for party `i` (a hash of the session key and of
//!    the ciphertext). It sends [`Envelope`] `i` to party `i`.
//! 2. Party `i` broadcasts a signed [`Complaint`] against `j` when it cannot use its envelope:
//!    - [`ComplaintKind::Open`] if the envelope is the committed one but does not decrypt to
//!      valid openings. It carries the ciphertext, its path and the session key, so everyone can
//!      repeat the check. A true `Open` complaint is signed evidence against the dealer; a false
//!      one is signed evidence against the complainer.
//!    - [`ComplaintKind::Missing`] if no committed envelope arrived or the committed key is not
//!      the pairwise session key. Nobody else can check this.
//! 3. The dealer answers each `Missing` complaint with a signed [`Answer`] that opens the
//!    complainer's leaves in public. A complaint opens only the complainer's own leaf.
//!
//! A dealer is qualified when its header is valid, no `Open` complaint against it is true, and
//! every `Missing` complaint has a valid answer ([`judge_dealer`]). The verdict is a function of
//! broadcast messages only, so all honest parties reach the same one. An honest dealer is always
//! qualified and never accused by valid evidence; an honest complainer is never accused either.
//!
//! The session key for an envelope is derived from the long-term pairwise key and the session, so
//! opening it in a complaint reveals nothing about other sessions.

use crate::gauss::{GaussianSampler, ShakeRng};
use crate::msg::{Hasher, Roster, Signable, Signed, ValidatorKeys};
use crate::pack::{pack_bits, unpack_bits};
use crate::params::{Setup, V3S_ROWS};
use crate::shamir::ShamirCtx;
use crate::v3s::{self, SessionId, SessionKind, V3sOpening, V3sProof, V3sSpec};
use pqtr_core::{
    Hash, body, keccak,
    merkle::{Path as MerklePath, Tree as MerkleTree},
};
use std::collections::BTreeMap;
use std::sync::Arc;

#[derive(Clone, Debug, PartialEq)]
pub struct DealingSpec {
    pub session: SessionId,
    pub blocks: Vec<V3sSpec>,
    pub dealers: Vec<usize>,
    pub q_bits: u32,
}

impl DealingSpec {
    fn block(setup: &Setup, dim: usize, sigma_deal: f64) -> V3sSpec {
        V3sSpec {
            rows: V3S_ROWS,
            dim,
            sigma_deal,
            degree: setup.degree(),
        }
    }

    /// The DKG: every validator deals `(s', s)` as one block of dimension `2d`.
    pub fn dkg(setup: &Setup) -> Self {
        let p = &setup.params;
        Self {
            session: SessionId {
                kind: SessionKind::Dkg,
                chain: setup.chain_id,
                epoch: setup.epoch,
                pool: 0,
            },
            blocks: vec![Self::block(setup, 2 * p.d, p.sigma_s_deal)],
            dealers: (0..setup.n).collect(),
            q_bits: p.q_bits,
        }
    }

    /// Prep of one pool: the committee deals `(p0, p1)` and `p3` as two separate blocks, each
    /// with its own width and proof (spec §5 step 2). Pools are never packed into one sharing.
    pub fn prep(setup: &Setup, pool: u64) -> Self {
        let p = &setup.params;
        Self {
            session: SessionId {
                kind: SessionKind::Prep,
                chain: setup.chain_id,
                epoch: setup.epoch,
                pool,
            },
            blocks: vec![
                Self::block(setup, 2 * p.d, p.sigma_p_deal),
                Self::block(setup, p.d, p.sigma_p_prime_deal),
            ],
            dealers: setup.committee(pool),
            q_bits: p.q_bits,
        }
    }

    pub fn is_dealer(&self, i: usize) -> bool {
        self.dealers.contains(&i)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DealHeader {
    pub session: SessionId,
    pub dealer: usize,
    pub proofs: Vec<V3sProof>,
    pub env_root: Hash,
    /// Commitment to the dealer's salt (DKG); zero for Prep.
    pub salt_commit: Hash,
}

impl Signable for DealHeader {
    const CTX: &'static [u8] = b"c1v2/deal-header";
    fn body_digest(&self) -> Hash {
        let mut h = Hasher::new(Self::CTX)
            .bytes(&self.session.bytes())
            .u64(self.dealer as u64)
            .u64(self.proofs.len() as u64);
        for p in &self.proofs {
            h = h.hash(&p.root).u64s(&p.v_coeffs);
        }
        h.hash(&self.env_root).hash(&self.salt_commit).finish()
    }
}

/// The private message from a dealer to one party.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Envelope {
    pub session: SessionId,
    pub dealer: usize,
    pub recipient: usize,
    pub key_commit: Hash,
    pub ct: Arc<Vec<u8>>,
    pub env_path: MerklePath,
}

impl Envelope {
    pub fn wire_bytes(&self) -> usize {
        25 + 8 + 32 + self.ct.len() + 4 + 32 * self.env_path.siblings.len()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ComplaintKind {
    Missing,
    Open {
        key_commit: Hash,
        ct: Arc<Vec<u8>>,
        env_path: MerklePath,
        key: [u8; 32],
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Complaint {
    pub session: SessionId,
    pub complainer: usize,
    pub dealer: usize,
    pub kind: ComplaintKind,
}

fn path_into(mut h: Hasher, p: &MerklePath) -> Hasher {
    h = h.u64(p.index as u64).u64(p.siblings.len() as u64);
    for s in &p.siblings {
        h = h.hash(s);
    }
    h
}

impl Signable for Complaint {
    const CTX: &'static [u8] = b"c1v2/complaint";
    fn body_digest(&self) -> Hash {
        let h = Hasher::new(Self::CTX)
            .bytes(&self.session.bytes())
            .u64(self.complainer as u64)
            .u64(self.dealer as u64);
        match &self.kind {
            ComplaintKind::Missing => h.u64(0).finish(),
            ComplaintKind::Open {
                key_commit,
                ct,
                env_path,
                key,
            } => path_into(h.u64(1).hash(key_commit).bytes(ct), env_path)
                .hash(key)
                .finish(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Answer {
    pub session: SessionId,
    pub dealer: usize,
    pub complainer: usize,
    pub openings: Vec<V3sOpening>,
}

impl Signable for Answer {
    const CTX: &'static [u8] = b"c1v2/answer";
    fn body_digest(&self) -> Hash {
        let mut h = Hasher::new(Self::CTX)
            .bytes(&self.session.bytes())
            .u64(self.dealer as u64)
            .u64(self.complainer as u64)
            .u64(self.openings.len() as u64);
        for o in &self.openings {
            h = path_into(h.u64s(&o.x_share).u64s(&o.y_share).hash(&o.salt), &o.path);
        }
        h.finish()
    }
}

/// Signed evidence of a deviation in a dealing session.
#[derive(Clone, Debug)]
pub enum DealingEvidence {
    /// The dealer committed to an envelope that does not hold valid openings.
    BadDealing {
        header: Arc<Signed<DealHeader>>,
        complaint: Arc<Signed<Complaint>>,
    },
    /// The complainer signed an `Open` complaint that does not show a fault.
    FalseComplaint {
        header: Arc<Signed<DealHeader>>,
        complaint: Arc<Signed<Complaint>>,
    },
}

impl DealingEvidence {
    pub fn culprit(&self) -> usize {
        match self {
            Self::BadDealing { header, .. } => header.signer,
            Self::FalseComplaint { complaint, .. } => complaint.signer,
        }
    }

    /// Re-run the public check behind the accusation.
    pub fn verify(&self, spec: &DealingSpec, shamir: &ShamirCtx, roster: &Roster) -> bool {
        let (header, complaint, want) = match self {
            Self::BadDealing { header, complaint } => (header, complaint, OpenVerdict::DealerFault),
            Self::FalseComplaint { header, complaint } => {
                (header, complaint, OpenVerdict::ComplainerFault)
            }
        };
        header_valid(spec, shamir, roster, header)
            && complaint.verify(roster)
            && complaint.body.session == spec.session
            && complaint.body.dealer == header.signer
            && complaint.body.complainer == complaint.signer
            && judge_open(spec, shamir, header, &complaint.body) == Some(want)
    }
}

/// The key of one envelope: derived from the pairwise key and the session.
pub fn session_key(pair_key: &[u8; 32], session: &SessionId, dealer: usize, recipient: usize) -> [u8; 32] {
    keccak(&[
        b"c1v2/ske",
        pair_key,
        &session.bytes(),
        &(dealer as u32).to_le_bytes(),
        &(recipient as u32).to_le_bytes(),
    ])
}

fn key_commitment(key: &[u8; 32]) -> Hash {
    keccak(&[b"c1v2/ske-commit", key])
}

fn envelope_aad(session: &SessionId, dealer: usize, recipient: usize) -> Vec<u8> {
    let mut aad = b"c1v2/env".to_vec();
    aad.extend_from_slice(&session.bytes());
    aad.extend_from_slice(&(dealer as u32).to_le_bytes());
    aad.extend_from_slice(&(recipient as u32).to_le_bytes());
    aad
}

fn env_leaf(session: &SessionId, dealer: usize, recipient: usize, key_commit: &Hash, ct: &[u8]) -> Hash {
    Hasher::new(b"c1v2/env-leaf")
        .bytes(&session.bytes())
        .u64(dealer as u64)
        .u64(recipient as u64)
        .hash(key_commit)
        .hash(&keccak(&[ct]))
        .finish()
}

fn encode_openings(spec: &DealingSpec, openings: &[&V3sOpening]) -> Vec<u8> {
    let mut out = Vec::new();
    for o in openings {
        pack_bits(&o.x_share, spec.q_bits, &mut out);
        pack_bits(&o.y_share, spec.q_bits, &mut out);
        out.extend_from_slice(&o.salt);
        out.extend_from_slice(&o.path.index.to_le_bytes());
        out.push(o.path.siblings.len() as u8);
        for s in &o.path.siblings {
            out.extend_from_slice(s);
        }
    }
    out
}

fn decode_openings(spec: &DealingSpec, q: u64, mut bytes: &[u8]) -> Option<Vec<V3sOpening>> {
    let mut out = Vec::with_capacity(spec.blocks.len());
    for b in &spec.blocks {
        let x_len = (b.dim * spec.q_bits as usize).div_ceil(8);
        let y_len = (b.rows * spec.q_bits as usize).div_ceil(8);
        let x_share = unpack_bits(bytes.get(..x_len)?, b.dim, spec.q_bits, q)?;
        bytes = &bytes[x_len..];
        let y_share = unpack_bits(bytes.get(..y_len)?, b.rows, spec.q_bits, q)?;
        bytes = &bytes[y_len..];
        let salt: [u8; 32] = bytes.get(..32)?.try_into().ok()?;
        bytes = &bytes[32..];
        let index = u32::from_le_bytes(bytes.get(..4)?.try_into().ok()?);
        let count = *bytes.get(4)? as usize;
        bytes = &bytes[5..];
        let mut siblings = Vec::with_capacity(count);
        for _ in 0..count {
            siblings.push(bytes.get(..32)?.try_into().ok()?);
            bytes = &bytes[32..];
        }
        out.push(V3sOpening {
            x_share,
            y_share,
            salt,
            path: MerklePath { index, siblings },
        });
    }
    bytes.is_empty().then_some(out)
}

pub fn salt_commitment(session: &SessionId, dealer: usize, salt: &[u8; 32]) -> Hash {
    keccak(&[
        b"c1v2/salt-commit",
        &session.bytes(),
        &(dealer as u32).to_le_bytes(),
        salt,
    ])
}

/// What a dealer produces in round 1.
pub struct Dealt {
    pub header: Signed<DealHeader>,
    pub envelopes: Vec<Envelope>,
    /// `[block][party]`, kept by the dealer to answer `Missing` complaints.
    pub openings: Vec<Vec<V3sOpening>>,
}

impl Dealt {
    /// Rebuild the envelope tree over the current envelopes and sign a header for it. An
    /// adversarial dealer uses this to commit to envelopes it has rewritten.
    pub fn recommit(&mut self, shamir: &ShamirCtx, keys: &ValidatorKeys) {
        let session = self.header.body.session;
        let dealer = keys.index;
        let leaves: Vec<Hash> = self
            .envelopes
            .iter()
            .enumerate()
            .map(|(i, e)| env_leaf(&session, dealer, i, &e.key_commit, &e.ct))
            .collect();
        let tree = MerkleTree::new(leaves).expect("non-empty");
        for (i, e) in self.envelopes.iter_mut().enumerate() {
            e.env_path = tree.path(i as u32).expect("leaf");
        }
        let mut body = self.header.body.clone();
        body.env_root = tree.root();
        debug_assert_eq!(shamir.n, self.envelopes.len());
        self.header = Signed::sign(body, dealer, &keys.sig_sk);
    }
}

/// Sample the secrets of an honest dealer: one Gaussian vector per block.
pub fn sample_secrets(spec: &DealingSpec, shamir: &ShamirCtx, rng: &mut ShakeRng) -> Vec<Vec<u64>> {
    spec.blocks
        .iter()
        .map(|b| GaussianSampler::new(b.sigma_deal).sample_vec_mod_q(shamir.m, b.dim, rng))
        .collect()
}

/// Deviations a dealer may choose. The honest dealer uses `Cheat::default()`.
#[derive(Default)]
pub struct Cheat<'a> {
    /// Replaces the sampled blinding vector `y` of each block.
    pub blindings: Option<&'a [Vec<u64>]>,
    /// Rewrites the parties' shares of a block (`block index, shares[party]`) before they are
    /// committed.
    #[allow(clippy::type_complexity)]
    pub tamper: Option<&'a dyn Fn(usize, &mut [Vec<u64>])>,
}

/// Round 1 for the given secrets. The honest dealer resamples `y` until its own proof passes
/// the public check (ENP24 Alg. 7 line 5).
pub fn deal(
    spec: &DealingSpec,
    shamir: &ShamirCtx,
    keys: &ValidatorKeys,
    secrets: &[Vec<u64>],
    blindings: Option<&[Vec<u64>]>,
    salt_commit: Hash,
    rng: &mut ShakeRng,
) -> Dealt {
    deal_inner(
        spec,
        shamir,
        keys,
        secrets,
        &Cheat {
            blindings,
            tamper: None,
        },
        true,
        salt_commit,
        rng,
    )
}

/// Round 1 for an arbitrary dealer. Deals once, whatever the proof looks like.
pub fn deal_cheating(
    spec: &DealingSpec,
    shamir: &ShamirCtx,
    keys: &ValidatorKeys,
    secrets: &[Vec<u64>],
    cheat: &Cheat,
    salt_commit: Hash,
    rng: &mut ShakeRng,
) -> Dealt {
    deal_inner(spec, shamir, keys, secrets, cheat, false, salt_commit, rng)
}

#[allow(clippy::too_many_arguments)]
fn deal_inner(
    spec: &DealingSpec,
    shamir: &ShamirCtx,
    keys: &ValidatorKeys,
    secrets: &[Vec<u64>],
    cheat: &Cheat,
    retry: bool,
    salt_commit: Hash,
    rng: &mut ShakeRng,
) -> Dealt {
    let blindings = cheat.blindings;
    let dealer = keys.index;
    let n = shamir.n;
    assert_eq!(secrets.len(), spec.blocks.len());
    let mut proofs = Vec::with_capacity(spec.blocks.len());
    let mut openings = Vec::with_capacity(spec.blocks.len());
    for (b, block) in spec.blocks.iter().enumerate() {
        let tamper_b = cheat.tamper.map(|t| move |shares: &mut [Vec<u64>]| t(b, shares));
        let tamper_ref: Option<&dyn Fn(&mut [Vec<u64>])> = tamper_b.as_ref().map(|t| t as _);
        let (proof, opens) = match blindings {
            Some(ys) => v3s::deal_cheating(
                block,
                shamir,
                &spec.session,
                b as u8,
                dealer,
                &secrets[b],
                &ys[b],
                tamper_ref,
                rng,
            ),
            None if tamper_ref.is_some() || !retry => {
                let y = GaussianSampler::new(v3s::sigma_y(block.rows, block.dim, block.sigma_deal))
                    .sample_vec_mod_q(shamir.m, block.rows, rng);
                v3s::deal_cheating(
                    block,
                    shamir,
                    &spec.session,
                    b as u8,
                    dealer,
                    &secrets[b],
                    &y,
                    tamper_ref,
                    rng,
                )
            }
            None => loop {
                let out = v3s::deal(block, shamir, &spec.session, b as u8, dealer, &secrets[b], rng);
                if v3s::verify_public(shamir.m, block, &out.0).is_ok() {
                    break out;
                }
            },
        };
        proofs.push(proof);
        openings.push(opens);
    }
    let mut cts = Vec::with_capacity(n);
    let mut commits = Vec::with_capacity(n);
    let mut leaves = Vec::with_capacity(n);
    for i in 0..n {
        let per_party: Vec<&V3sOpening> = openings.iter().map(|blk| &blk[i]).collect();
        let pt = encode_openings(spec, &per_party);
        let key = session_key(&keys.pair_out[i], &spec.session, dealer, i);
        let ct = body::seal(&key, &envelope_aad(&spec.session, dealer, i), &pt).expect("seal");
        let commit = key_commitment(&key);
        leaves.push(env_leaf(&spec.session, dealer, i, &commit, &ct));
        cts.push(Arc::new(ct));
        commits.push(commit);
    }
    let tree = MerkleTree::new(leaves).expect("non-empty");
    let header = Signed::sign(
        DealHeader {
            session: spec.session,
            dealer,
            proofs,
            env_root: tree.root(),
            salt_commit,
        },
        dealer,
        &keys.sig_sk,
    );
    let envelopes = (0..n)
        .map(|i| Envelope {
            session: spec.session,
            dealer,
            recipient: i,
            key_commit: commits[i],
            ct: cts[i].clone(),
            env_path: tree.path(i as u32).expect("leaf"),
        })
        .collect();
    Dealt {
        header,
        envelopes,
        openings,
    }
}

/// Public validity of a header: signature, membership, shape and the V3S norm check.
pub fn header_valid(
    spec: &DealingSpec,
    shamir: &ShamirCtx,
    roster: &Roster,
    header: &Signed<DealHeader>,
) -> bool {
    let h = &header.body;
    h.session == spec.session
        && h.dealer == header.signer
        && spec.is_dealer(h.dealer)
        && h.proofs.len() == spec.blocks.len()
        && header.verify(roster)
        && spec
            .blocks
            .iter()
            .zip(&h.proofs)
            .all(|(b, p)| v3s::verify_public(shamir.m, b, p).is_ok())
}

fn open_envelope(
    spec: &DealingSpec,
    shamir: &ShamirCtx,
    header: &DealHeader,
    recipient: usize,
    key: &[u8; 32],
    ct: &[u8],
) -> Option<Vec<V3sOpening>> {
    let pt = body::open(key, &envelope_aad(&spec.session, header.dealer, recipient), ct).ok()?;
    let openings = decode_openings(spec, shamir.m.q, &pt)?;
    // Callers have checked the header, which includes the public part of every proof.
    for (b, (block, opening)) in spec.blocks.iter().zip(&openings).enumerate() {
        v3s::verify_share(
            block,
            shamir,
            &spec.session,
            b as u8,
            header.dealer,
            recipient,
            &header.proofs[b],
            opening,
        )
        .ok()?;
    }
    Some(openings)
}

pub enum Received {
    /// The x-shares of each block.
    Accepted(Vec<Vec<u64>>),
    Complain(ComplaintKind),
    /// The header fails a public check; the dealer is unqualified for everyone.
    HeaderInvalid,
}

/// Round 2 for one dealer, run by party `me`.
pub fn receive(
    spec: &DealingSpec,
    shamir: &ShamirCtx,
    roster: &Roster,
    keys: &ValidatorKeys,
    header: &Signed<DealHeader>,
    envelope: Option<&Envelope>,
) -> Received {
    if !header_valid(spec, shamir, roster, header) {
        return Received::HeaderInvalid;
    }
    let me = keys.index;
    let dealer = header.signer;
    let Some(env) = envelope else {
        return Received::Complain(ComplaintKind::Missing);
    };
    if env.session != spec.session || env.dealer != dealer || env.recipient != me {
        return Received::Complain(ComplaintKind::Missing);
    }
    let leaf = env_leaf(&spec.session, dealer, me, &env.key_commit, &env.ct);
    if env.env_path.index != me as u32
        || !env.env_path.verify(&header.body.env_root, shamir.n as u32, leaf)
    {
        return Received::Complain(ComplaintKind::Missing);
    }
    let key = session_key(&keys.pair_in[dealer], &spec.session, dealer, me);
    if key_commitment(&key) != env.key_commit {
        return Received::Complain(ComplaintKind::Missing);
    }
    match open_envelope(spec, shamir, &header.body, me, &key, &env.ct) {
        Some(openings) => Received::Accepted(openings.into_iter().map(|o| o.x_share).collect()),
        None => Received::Complain(ComplaintKind::Open {
            key_commit: env.key_commit,
            ct: env.ct.clone(),
            env_path: env.env_path.clone(),
            key,
        }),
    }
}

/// Measurement harness only. Decrypts the envelope and takes the shares without checking the
/// envelope commitment or the V3S relation. An honest validator never does this; the n = 2000
/// measurement run uses it for the validators outside its verifying sample, to bound the
/// simulation's total CPU time (docs/reports/pqtr-c1-v2.md, measurements).
pub fn receive_without_share_check(
    spec: &DealingSpec,
    shamir: &ShamirCtx,
    roster: &Roster,
    keys: &ValidatorKeys,
    header: &Signed<DealHeader>,
    envelope: Option<&Envelope>,
) -> Received {
    if !header_valid(spec, shamir, roster, header) {
        return Received::HeaderInvalid;
    }
    let (me, dealer) = (keys.index, header.signer);
    let Some(env) = envelope else {
        return Received::Complain(ComplaintKind::Missing);
    };
    let key = session_key(&keys.pair_in[dealer], &spec.session, dealer, me);
    let opened = body::open(&key, &envelope_aad(&spec.session, dealer, me), &env.ct)
        .ok()
        .and_then(|pt| decode_openings(spec, shamir.m.q, &pt));
    match opened {
        Some(openings) => Received::Accepted(openings.into_iter().map(|o| o.x_share).collect()),
        None => Received::Complain(ComplaintKind::Missing),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OpenVerdict {
    DealerFault,
    ComplainerFault,
}

/// Judge an `Open` complaint. `None` for a `Missing` complaint.
fn judge_open(
    spec: &DealingSpec,
    shamir: &ShamirCtx,
    header: &Signed<DealHeader>,
    c: &Complaint,
) -> Option<OpenVerdict> {
    let ComplaintKind::Open {
        key_commit,
        ct,
        env_path,
        key,
    } = &c.kind
    else {
        return None;
    };
    let leaf = env_leaf(&spec.session, c.dealer, c.complainer, key_commit, ct);
    let committed = env_path.index == c.complainer as u32
        && env_path.verify(&header.body.env_root, shamir.n as u32, leaf)
        && key_commitment(key) == *key_commit;
    if !committed {
        // Not the dealer's envelope, or not its key: the accusation shows nothing.
        return Some(OpenVerdict::ComplainerFault);
    }
    Some(
        if open_envelope(spec, shamir, &header.body, c.complainer, key, ct).is_some() {
            OpenVerdict::ComplainerFault
        } else {
            OpenVerdict::DealerFault
        },
    )
}

/// Round 3: the dealer's answers to the `Missing` complaints against it.
pub fn answer_complaints(
    spec: &DealingSpec,
    roster: &Roster,
    keys: &ValidatorKeys,
    openings: &[Vec<V3sOpening>],
    complaints: &[Arc<Signed<Complaint>>],
) -> Vec<Signed<Answer>> {
    let dealer = keys.index;
    let mut done = vec![false; roster.n()];
    let mut out = Vec::new();
    for c in complaints {
        let b = &c.body;
        if b.session != spec.session
            || b.dealer != dealer
            || b.complainer != c.signer
            || b.complainer >= roster.n()
            || b.kind != ComplaintKind::Missing
            || done[b.complainer]
            || !c.verify(roster)
        {
            continue;
        }
        done[b.complainer] = true;
        out.push(Signed::sign(
            Answer {
                session: spec.session,
                dealer,
                complainer: b.complainer,
                openings: openings.iter().map(|blk| blk[b.complainer].clone()).collect(),
            },
            dealer,
            &keys.sig_sk,
        ));
    }
    out
}

/// The verdict on one dealer, a function of broadcast messages.
#[derive(Clone, Debug, Default)]
pub struct DealerVerdict {
    pub qualified: bool,
    /// Why an unqualified dealer was dropped, when there is no signed evidence for it.
    pub excluded_without_evidence: Option<&'static str>,
    pub evidence: Vec<DealingEvidence>,
    /// Shares opened in public by a valid answer: complainer -> x-shares per block.
    pub public_shares: BTreeMap<usize, Vec<Vec<u64>>>,
}

/// Decide whether `header`'s dealer is qualified, given every complaint against it and every
/// answer it broadcast.
pub fn judge_dealer(
    spec: &DealingSpec,
    shamir: &ShamirCtx,
    roster: &Roster,
    header: &Arc<Signed<DealHeader>>,
    complaints: &[Arc<Signed<Complaint>>],
    answers: &[Arc<Signed<Answer>>],
) -> DealerVerdict {
    let mut v = DealerVerdict::default();
    if !header_valid(spec, shamir, roster, header) {
        v.excluded_without_evidence = Some("invalid header");
        return v;
    }
    let dealer = header.signer;
    let mut qualified = true;
    let mut seen = vec![false; roster.n()];
    for c in complaints {
        let b = &c.body;
        if b.session != spec.session
            || b.dealer != dealer
            || b.complainer != c.signer
            || b.complainer >= roster.n()
            || seen[b.complainer]
            || !c.verify(roster)
        {
            continue;
        }
        seen[b.complainer] = true;
        match judge_open(spec, shamir, header, b) {
            Some(OpenVerdict::DealerFault) => {
                qualified = false;
                v.evidence.push(DealingEvidence::BadDealing {
                    header: header.clone(),
                    complaint: c.clone(),
                });
            }
            Some(OpenVerdict::ComplainerFault) => {
                v.evidence.push(DealingEvidence::FalseComplaint {
                    header: header.clone(),
                    complaint: c.clone(),
                });
            }
            None => {
                let opened = answers.iter().find_map(|a| {
                    let ab = &a.body;
                    if a.signer != dealer
                        || ab.dealer != dealer
                        || ab.session != spec.session
                        || ab.complainer != b.complainer
                        || ab.openings.len() != spec.blocks.len()
                        || !a.verify(roster)
                    {
                        return None;
                    }
                    for (blk, (block, opening)) in spec.blocks.iter().zip(&ab.openings).enumerate() {
                        v3s::verify_opening(
                            block,
                            shamir,
                            &spec.session,
                            blk as u8,
                            dealer,
                            b.complainer,
                            &header.body.proofs[blk],
                            opening,
                        )
                        .ok()?;
                    }
                    Some(ab.openings.iter().map(|o| o.x_share.clone()).collect::<Vec<_>>())
                });
                match opened {
                    Some(shares) => {
                        v.public_shares.insert(b.complainer, shares);
                    }
                    None => {
                        qualified = false;
                        v.excluded_without_evidence = Some("unanswered complaint");
                    }
                }
            }
        }
    }
    v.qualified = qualified;
    v
}

/// One party's view of a dealing session.
pub struct DealingState {
    pub spec: DealingSpec,
    /// Shares accepted from dealers whose verdict is still open.
    pending: BTreeMap<usize, Vec<Vec<u64>>>,
    /// Dealers this party complained about with `Missing`.
    complained_missing: Vec<usize>,
    /// Sum of the shares of the dealers settled as qualified, per block.
    aggregate: Vec<Vec<u64>>,
    pub qualified: Vec<usize>,
    pub settled: Vec<usize>,
    /// Qualified dealers from which this party holds no share. Empty for an honest party.
    pub without_share: Vec<usize>,
}

impl DealingState {
    pub fn new(spec: DealingSpec) -> Self {
        let aggregate = spec.blocks.iter().map(|b| vec![0u64; b.dim]).collect();
        Self {
            spec,
            pending: BTreeMap::new(),
            complained_missing: Vec::new(),
            aggregate,
            qualified: Vec::new(),
            settled: Vec::new(),
            without_share: Vec::new(),
        }
    }

    /// Round 2 for one dealer. Returns the complaint to broadcast, if any.
    pub fn on_dealing(
        &mut self,
        shamir: &ShamirCtx,
        roster: &Roster,
        keys: &ValidatorKeys,
        header: &Signed<DealHeader>,
        envelope: Option<&Envelope>,
    ) -> Option<Signed<Complaint>> {
        self.on_dealing_with(shamir, roster, keys, header, envelope, true)
    }

    /// As [`Self::on_dealing`]; `check = false` is the measurement shortcut of
    /// [`receive_without_share_check`].
    pub fn on_dealing_with(
        &mut self,
        shamir: &ShamirCtx,
        roster: &Roster,
        keys: &ValidatorKeys,
        header: &Signed<DealHeader>,
        envelope: Option<&Envelope>,
        check: bool,
    ) -> Option<Signed<Complaint>> {
        let dealer = header.signer;
        let received = if check {
            receive(&self.spec, shamir, roster, keys, header, envelope)
        } else {
            receive_without_share_check(&self.spec, shamir, roster, keys, header, envelope)
        };
        let kind = match received {
            Received::Accepted(shares) => {
                self.pending.insert(dealer, shares);
                return None;
            }
            Received::HeaderInvalid => return None,
            Received::Complain(kind) => kind,
        };
        if kind == ComplaintKind::Missing {
            self.complained_missing.push(dealer);
        }
        Some(Signed::sign(
            Complaint {
                session: self.spec.session,
                complainer: keys.index,
                dealer,
                kind,
            },
            keys.index,
            &keys.sig_sk,
        ))
    }

    /// Fold one dealer's verdict into the aggregate.
    pub fn settle(&mut self, shamir: &ShamirCtx, me: usize, dealer: usize, verdict: &DealerVerdict) {
        if self.settled.contains(&dealer) {
            return;
        }
        self.settled.push(dealer);
        let pending = self.pending.remove(&dealer);
        if !verdict.qualified {
            return;
        }
        // A qualified dealer has given this party a valid share: either the accepted envelope
        // or the public answer to its `Missing` complaint.
        let shares = match pending.or_else(|| verdict.public_shares.get(&me).cloned()) {
            Some(s) => s,
            None => {
                // Unreachable for an honest party: its own check is the judge's check.
                self.without_share.push(dealer);
                return;
            }
        };
        for (agg, share) in self.aggregate.iter_mut().zip(&shares) {
            for (a, &s) in agg.iter_mut().zip(share) {
                *a = shamir.m.add(*a, s);
            }
        }
        self.qualified.push(dealer);
        self.qualified.sort_unstable();
    }

    pub fn aggregate(&self) -> &[Vec<u64>] {
        &self.aggregate
    }

    pub fn into_aggregate(self) -> Vec<Vec<u64>> {
        self.aggregate
    }
}
