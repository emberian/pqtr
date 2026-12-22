//! One dealing session: every dealer of the session shares short secrets with V3S proofs, and
//! complaints settle which dealers are qualified (spec §4 steps 2-3, §5 steps 2-3).
//!
//! The session's public messages (headers, complaints, answers) are the session's transcript.
//! In a deployment the transcript is on chain and the session closes at a fixed height; here the
//! simulator's broadcast channel plays that part. Envelopes are private.
//!
//! 1. Dealer `j` publishes a signed [`DealHeader`]: the V3S proofs and the root of a Merkle tree
//!    whose `i`-th leaf commits to the ciphertext for party `i`. It sends [`Envelope`] `i` to
//!    party `i`. The ciphertext is sealed under a key derived from the pairwise key
//!    `K_{j -> i}`, which `j` signed at setup.
//! 2. Party `i` publishes a signed [`Complaint`] against `j` when it cannot use its envelope:
//!    - [`ComplaintKind::Missing`] if no committed envelope arrived. Nobody else can check this.
//!    - [`ComplaintKind::Open`] if the committed ciphertext does not decrypt to valid openings.
//!      It carries the ciphertext, its path, the pairwise key and the dealer's signature on that
//!      key, so everyone can repeat the check. A true `Open` complaint is signed evidence
//!      against the dealer; a false one is signed evidence against the complainer.
//! 3. The dealer answers each `Missing` complaint with a signed [`Answer`]: the committed
//!    envelope, still encrypted. Nothing is ever opened in public by a dealer.
//! 4. A complainer that got its envelope through an answer checks it and may now publish an
//!    `Open` complaint.
//!
//! A dealer is qualified when its header is valid, no `Open` complaint against it is true, and
//! every `Missing` complaint has an answer that carries the committed envelope
//! ([`judge_dealer`]). The verdict is a function of the transcript only, so all parties that
//! read the same transcript reach the same one.
//!
//! What this gives without any timing assumption: the transcript never contains a share of an
//! honest dealer in the clear. An `Open` complaint reveals `K_{j -> i}`, and an honest `i`
//! publishes one only against a dealer that committed to a bad ciphertext, so one of `i`, `j`
//! is corrupt and the adversary already had the key. Timing affects only who is qualified and
//! which validators end with a share.

use crate::gauss::{GaussianSampler, ShakeRng};
use crate::msg::{Hasher, PAIR_KEY_CTX, Roster, Signable, Signed, ValidatorKeys, pair_key_digest};
use crate::pack::{pack_bits, unpack_bits};
use crate::par;
use crate::params::{Setup, V3S_ROWS};
use crate::shamir::ShamirCtx;
use crate::v3s::{self, SessionId, SessionKind, V3sOpening, V3sProof, V3sSpec};
use pqtr_core::{
    Hash, body, keccak,
    merkle::{Path as MerklePath, Tree as MerkleTree},
    shake_lanes,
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
    pub ct: Arc<Vec<u8>>,
    pub env_path: MerklePath,
}

impl Envelope {
    pub fn wire_bytes(&self) -> usize {
        25 + 8 + self.ct.len() + 4 + 32 * self.env_path.siblings.len()
    }

    /// Whether this is the envelope `header`'s dealer committed to for `recipient`.
    pub fn committed_under(&self, header: &DealHeader, recipient: usize, n: usize) -> bool {
        self.session == header.session
            && self.dealer == header.dealer
            && self.recipient == recipient
            && self.env_path.index == recipient as u32
            && self.env_path.verify(
                &header.env_root,
                n as u32,
                env_leaf(&self.session, self.dealer, recipient, &self.ct),
            )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ComplaintKind {
    Missing,
    Open {
        ct: Arc<Vec<u8>>,
        env_path: MerklePath,
        /// `K_{dealer -> complainer}`.
        pair_key: [u8; 32],
        /// The dealer's setup signature over `(dealer, complainer, pair_key)`.
        pair_sig: Vec<u8>,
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
                ct,
                env_path,
                pair_key,
                pair_sig,
            } => path_into(h.u64(1).bytes(ct), env_path)
                .hash(pair_key)
                .bytes(pair_sig)
                .finish(),
        }
    }
}

/// A dealer's reply to a `Missing` complaint: the committed envelope, as sent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Answer {
    pub envelope: Envelope,
}

impl Signable for Answer {
    const CTX: &'static [u8] = b"c1v2/answer";
    fn body_digest(&self) -> Hash {
        let e = &self.envelope;
        path_into(
            Hasher::new(Self::CTX)
                .bytes(&e.session.bytes())
                .u64(e.dealer as u64)
                .u64(e.recipient as u64)
                .bytes(&e.ct),
            &e.env_path,
        )
        .finish()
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
            && judge_open(spec, shamir, roster, header, &complaint.body) == Some(want)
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

fn envelope_aad(session: &SessionId, dealer: usize, recipient: usize) -> Vec<u8> {
    let mut aad = b"c1v2/env".to_vec();
    aad.extend_from_slice(&session.bytes());
    aad.extend_from_slice(&(dealer as u32).to_le_bytes());
    aad.extend_from_slice(&(recipient as u32).to_le_bytes());
    aad
}

fn env_leaf(session: &SessionId, dealer: usize, recipient: usize, ct: &[u8]) -> Hash {
    Hasher::new(b"c1v2/env-leaf")
        .bytes(&session.bytes())
        .u64(dealer as u64)
        .u64(recipient as u64)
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

/// The ciphertext of one party's openings under the session key derived from `pair_key`.
pub fn seal_openings(
    spec: &DealingSpec,
    pair_key: &[u8; 32],
    dealer: usize,
    recipient: usize,
    openings: &[&V3sOpening],
) -> Vec<u8> {
    let key = session_key(pair_key, &spec.session, dealer, recipient);
    let pt = encode_openings(spec, openings);
    body::seal(&key, &envelope_aad(&spec.session, dealer, recipient), &pt).expect("seal")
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
    /// `[block][party]`: the plaintext openings. A dealer never publishes these.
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
            .map(|(i, e)| env_leaf(&session, dealer, i, &e.ct))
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
    let mut leaves = Vec::with_capacity(n);
    for i in 0..n {
        let per_party: Vec<&V3sOpening> = openings.iter().map(|blk| &blk[i]).collect();
        let ct = seal_openings(spec, &keys.pair_out[i], dealer, i, &per_party);
        leaves.push(env_leaf(&spec.session, dealer, i, &ct));
        cts.push(Arc::new(ct));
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

/// The powers of `party`'s evaluation point for each block of the session.
fn party_points(spec: &DealingSpec, shamir: &ShamirCtx, party: usize) -> Vec<v3s::PartyPoint> {
    spec.blocks
        .iter()
        .map(|b| v3s::PartyPoint::new(shamir, party, b.degree))
        .collect()
}

/// A ciphertext for one recipient with the header that should commit to it and the session
/// key to open it with.
type Sealed<'a> = (&'a DealHeader, [u8; 32], &'a [u8]);

fn open_envelope(
    spec: &DealingSpec,
    shamir: &ShamirCtx,
    header: &DealHeader,
    recipient: usize,
    key: &[u8; 32],
    ct: &[u8],
) -> Option<Vec<V3sOpening>> {
    let points = party_points(spec, shamir, recipient);
    open_envelopes(spec, shamir, recipient, &points, &[(header, *key, ct)])
        .pop()
        .flatten()
}

/// Decrypt the ciphertexts several dealers addressed to `recipient` and check what they hold:
/// for each, the openings if it decrypts to openings that pass the V3S share check. The verdict
/// on a ciphertext is the one it gets alone; the share checks of one block run side by side
/// ([`v3s::verify_shares`]).
fn open_envelopes(
    spec: &DealingSpec,
    shamir: &ShamirCtx,
    recipient: usize,
    points: &[v3s::PartyPoint],
    sealed: &[Sealed],
) -> Vec<Option<Vec<V3sOpening>>> {
    let mut opened: Vec<Option<Vec<V3sOpening>>> = sealed
        .iter()
        .map(|(header, key, ct)| {
            let aad = envelope_aad(&spec.session, header.dealer, recipient);
            let pt = body::open(key, &aad, ct).ok()?;
            decode_openings(spec, shamir.m.q, &pt)
        })
        .collect();
    // Callers have checked the headers, which includes the public part of every proof.
    for (b, block) in spec.blocks.iter().enumerate() {
        let live: Vec<usize> = (0..sealed.len()).filter(|&i| opened[i].is_some()).collect();
        let shares: Vec<v3s::DealtShare> = live
            .iter()
            .filter_map(|&i| {
                Some(v3s::DealtShare {
                    dealer: sealed[i].0.dealer,
                    proof: &sealed[i].0.proofs[b],
                    opening: &opened[i].as_ref()?[b],
                })
            })
            .collect();
        let verdicts = v3s::verify_shares(block, shamir, &spec.session, b as u8, &points[b], &shares);
        for (&i, verdict) in live.iter().zip(&verdicts) {
            if verdict.is_err() {
                opened[i] = None;
            }
        }
    }
    opened
}

pub enum Received {
    /// The x-shares of each block.
    Accepted(Vec<Vec<u64>>),
    Complain(ComplaintKind),
    /// The header fails a public check; the dealer is unqualified for everyone.
    HeaderInvalid,
}

/// One dealer's header and the envelope that reached the receiving party, if one did.
pub type Incoming<'a> = (&'a Signed<DealHeader>, Option<&'a Envelope>);

/// Check one dealer's header and the envelope it gave party `me`, whether the envelope came
/// directly or through an [`Answer`].
pub fn receive(
    spec: &DealingSpec,
    shamir: &ShamirCtx,
    roster: &Roster,
    keys: &ValidatorKeys,
    header: &Signed<DealHeader>,
    envelope: Option<&Envelope>,
) -> Received {
    receive_many(spec, shamir, roster, keys, &[(header, envelope)], 1)
        .pop()
        .expect("one result per dealing")
}

/// [`receive`] for many dealers of one session, on up to `threads` threads: the result for
/// each dealing, in order. Each result is the one [`receive`] gives for that dealing alone,
/// whatever the other dealings hold and whatever `threads` is. The dealings are independent;
/// they are taken a few at a time so that their challenge matrices are expanded together.
pub fn receive_many(
    spec: &DealingSpec,
    shamir: &ShamirCtx,
    roster: &Roster,
    keys: &ValidatorKeys,
    dealings: &[Incoming],
    threads: usize,
) -> Vec<Received> {
    let points = party_points(spec, shamir, keys.index);
    par::map_chunks(dealings, shake_lanes::width(), threads, |group| {
        receive_group(spec, shamir, roster, keys, &points, group)
    })
}

fn receive_group(
    spec: &DealingSpec,
    shamir: &ShamirCtx,
    roster: &Roster,
    keys: &ValidatorKeys,
    points: &[v3s::PartyPoint],
    group: &[Incoming],
) -> Vec<Received> {
    let me = keys.index;
    let mut out: Vec<Option<Received>> = group.iter().map(|_| None).collect();
    // The dealings with a valid header and a committed envelope: their place in the group,
    // the envelope, and the ciphertext with its key.
    let mut committed: Vec<(usize, &Envelope)> = Vec::new();
    let mut sealed: Vec<Sealed> = Vec::new();
    for (at, &(header, envelope)) in group.iter().enumerate() {
        if !header_valid(spec, shamir, roster, header) {
            out[at] = Some(Received::HeaderInvalid);
            continue;
        }
        let dealer = header.signer;
        let Some(env) = envelope.filter(|e| e.committed_under(&header.body, me, shamir.n)) else {
            out[at] = Some(Received::Complain(ComplaintKind::Missing));
            continue;
        };
        let key = session_key(&keys.pair_in[dealer], &spec.session, dealer, me);
        committed.push((at, env));
        sealed.push((&header.body, key, env.ct.as_slice()));
    }
    let opened = open_envelopes(spec, shamir, me, points, &sealed);
    for ((at, env), openings) in committed.into_iter().zip(opened) {
        let dealer = env.dealer;
        out[at] = Some(match openings {
            Some(openings) => Received::Accepted(openings.into_iter().map(|o| o.x_share).collect()),
            None => Received::Complain(ComplaintKind::Open {
                ct: env.ct.clone(),
                env_path: env.env_path.clone(),
                pair_key: keys.pair_in[dealer],
                pair_sig: keys.pair_in_sig.from_dealer(dealer),
            }),
        });
    }
    out.into_iter()
        .map(|r| r.expect("every dealing has a result"))
        .collect()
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
///
/// The complainer is at fault unless all of these hold: the ciphertext is the one the dealer
/// committed to for the complainer; the pairwise key carries the dealer's signature; and the
/// ciphertext does not decrypt, under the session key derived from that pairwise key, to
/// openings that pass the V3S share check.
fn judge_open(
    spec: &DealingSpec,
    shamir: &ShamirCtx,
    roster: &Roster,
    header: &Signed<DealHeader>,
    c: &Complaint,
) -> Option<OpenVerdict> {
    let ComplaintKind::Open {
        ct,
        env_path,
        pair_key,
        pair_sig,
    } = &c.kind
    else {
        return None;
    };
    let leaf = env_leaf(&spec.session, c.dealer, c.complainer, ct);
    let committed = env_path.index == c.complainer as u32
        && env_path.verify(&header.body.env_root, shamir.n as u32, leaf);
    let key_is_dealers = c.dealer < roster.n()
        && roster.vks[c.dealer].verify(
            PAIR_KEY_CTX,
            &pair_key_digest(c.dealer, c.complainer, pair_key),
            pair_sig,
        );
    if !committed || !key_is_dealers {
        // Not the dealer's envelope, or not a key the dealer signed: the accusation shows nothing.
        return Some(OpenVerdict::ComplainerFault);
    }
    let key = session_key(pair_key, &spec.session, c.dealer, c.complainer);
    Some(
        if open_envelope(spec, shamir, &header.body, c.complainer, &key, ct).is_some() {
            OpenVerdict::ComplainerFault
        } else {
            OpenVerdict::DealerFault
        },
    )
}

/// Round 3: the dealer's answers to the `Missing` complaints against it. Each answer is the
/// envelope the dealer committed to for the complainer, still encrypted.
pub fn answer_complaints(
    spec: &DealingSpec,
    roster: &Roster,
    keys: &ValidatorKeys,
    envelopes: &[Envelope],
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
                envelope: envelopes[b.complainer].clone(),
            },
            dealer,
            &keys.sig_sk,
        ));
    }
    out
}

/// Whether `a` answers a `Missing` complaint of `complainer` against `header`'s dealer.
pub fn answer_valid(
    shamir: &ShamirCtx,
    roster: &Roster,
    header: &Signed<DealHeader>,
    complainer: usize,
    a: &Signed<Answer>,
) -> bool {
    a.signer == header.signer
        && a.body.envelope.committed_under(&header.body, complainer, shamir.n)
        && a.verify(roster)
}

/// The verdict on one dealer, a function of broadcast messages.
#[derive(Clone, Debug, Default)]
pub struct DealerVerdict {
    pub qualified: bool,
    /// Why an unqualified dealer was dropped, when there is no signed evidence for it.
    pub excluded_without_evidence: Option<&'static str>,
    pub evidence: Vec<DealingEvidence>,
}

/// Decide whether `header`'s dealer is qualified, given every complaint against it and every
/// answer it published. Per complainer, one `Missing` complaint and one `Open` complaint count
/// (an `Open` complaint can follow an answer).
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
    let mut seen_missing = vec![false; roster.n()];
    let mut seen_open = vec![false; roster.n()];
    for c in complaints {
        let b = &c.body;
        if b.session != spec.session
            || b.dealer != dealer
            || b.complainer != c.signer
            || b.complainer >= roster.n()
        {
            continue;
        }
        let seen = match b.kind {
            ComplaintKind::Missing => &mut seen_missing,
            ComplaintKind::Open { .. } => &mut seen_open,
        };
        if seen[b.complainer] || !c.verify(roster) {
            continue;
        }
        seen[b.complainer] = true;
        match judge_open(spec, shamir, roster, header, b) {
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
                if !answers.iter().any(|a| answer_valid(shamir, roster, header, b.complainer, a)) {
                    qualified = false;
                    v.excluded_without_evidence = Some("unanswered complaint");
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
    /// Qualified dealers from which this party holds no share.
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
        let received = if check {
            receive(&self.spec, shamir, roster, keys, header, envelope)
        } else {
            receive_without_share_check(&self.spec, shamir, roster, keys, header, envelope)
        };
        self.note_received(keys, header.signer, received)
    }

    /// Round 2 for many dealers at once: what [`Self::on_dealing`] returns for each, in order.
    /// The checks run on up to `threads` threads ([`receive_many`]); the state then changes in
    /// the order of `dealings`, as if they had been handed over one at a time.
    pub fn on_dealings(
        &mut self,
        shamir: &ShamirCtx,
        roster: &Roster,
        keys: &ValidatorKeys,
        dealings: &[Incoming],
        threads: usize,
    ) -> Vec<Option<Signed<Complaint>>> {
        let received = receive_many(&self.spec, shamir, roster, keys, dealings, threads);
        dealings
            .iter()
            .zip(received)
            .map(|((header, _), r)| self.note_received(keys, header.signer, r))
            .collect()
    }

    /// Keep an accepted share, or sign the complaint that the result calls for.
    fn note_received(
        &mut self,
        keys: &ValidatorKeys,
        dealer: usize,
        received: Received,
    ) -> Option<Signed<Complaint>> {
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

    /// Round 4: an answer to this party's `Missing` complaint. Takes the share if the answered
    /// envelope is good; returns an `Open` complaint if it is committed but bad. An answer that
    /// does not carry the committed envelope is ignored (the judge treats the complaint as
    /// unanswered).
    pub fn on_answer(
        &mut self,
        shamir: &ShamirCtx,
        roster: &Roster,
        keys: &ValidatorKeys,
        header: &Signed<DealHeader>,
        answer: &Signed<Answer>,
    ) -> Option<Signed<Complaint>> {
        let dealer = header.signer;
        let me = keys.index;
        if !self.complained_missing.contains(&dealer)
            || self.pending.contains_key(&dealer)
            || !answer_valid(shamir, roster, header, me, answer)
        {
            return None;
        }
        match receive(&self.spec, shamir, roster, keys, header, Some(&answer.body.envelope)) {
            Received::Accepted(shares) => {
                self.pending.insert(dealer, shares);
                None
            }
            Received::Complain(kind @ ComplaintKind::Open { .. }) => Some(Signed::sign(
                Complaint {
                    session: self.spec.session,
                    complainer: me,
                    dealer,
                    kind,
                },
                me,
                &keys.sig_sk,
            )),
            Received::Complain(ComplaintKind::Missing) | Received::HeaderInvalid => None,
        }
    }

    /// Fold one dealer's verdict into the aggregate.
    pub fn settle(&mut self, shamir: &ShamirCtx, dealer: usize, verdict: &DealerVerdict) {
        if self.settled.contains(&dealer) {
            return;
        }
        self.settled.push(dealer);
        let pending = self.pending.remove(&dealer);
        if !verdict.qualified {
            return;
        }
        // This party holds a share of a qualified dealer if its envelope arrived, directly or
        // through an answer, before the session closed. Otherwise it has no share of this
        // dealer and cannot use the aggregate.
        let Some(shares) = pending else {
            self.without_share.push(dealer);
            return;
        };
        for (agg, share) in self.aggregate.iter_mut().zip(&shares) {
            for (a, &s) in agg.iter_mut().zip(share) {
                *a = shamir.m.add(*a, s);
            }
        }
        self.qualified.push(dealer);
        self.qualified.sort_unstable();
    }

    /// Every dealer the transcript qualifies, whether or not this party holds its share.
    pub fn all_qualified(&self) -> Vec<usize> {
        let mut q: Vec<usize> = self.qualified.iter().chain(&self.without_share).copied().collect();
        q.sort_unstable();
        q
    }

    pub fn aggregate(&self) -> &[Vec<u64>] {
        &self.aggregate
    }

    pub fn into_aggregate(self) -> Vec<Vec<u64>> {
        self.aggregate
    }
}
