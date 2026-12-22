//! One validator: its keys, its shares, its consensus state, its copy of the chain's state and
//! its release state.
//!
//! A [`Validator`] sees only what is delivered to it. The DKG and the Prep sessions that a
//! harness runs before the first block are driven round by round over a broadcast channel;
//! consensus, the Prep sessions the chain opens and the post-decision messages are driven by
//! [`Validator::handle`], [`Validator::on_timeout`] and [`Validator::on_tick`] under any
//! delivery order.
//!
//! The release rules (spec §6-§8, consistency-liveness.md §2.7):
//! - The pool of a height is the one the chain's state assigns to it ([`ChainState`]), a
//!   function of the blocks this validator has decided. A height can be given a second pool.
//! - ω for `(height, pool)` is sent only after this validator has decided the height with a
//!   certificate it verified and its chain state assigns the pool to the height; ζ only after
//!   it also holds a W-certificate whose value a quorum echoed. Nothing else triggers either.
//!   The chain makes at most as many assignments as the master key's release budget.
//! - A pool is bound to the first identity it is used for and kept until ζ is sent. No timeout
//!   erases a pool.
//! - A vote counts on its own signature. Its extension is processed separately and ignored if
//!   it is not a valid ω, echo or ζ message.
//! - A validator without a master key applies no block and sends nothing.

use crate::chain::{self, ChainCtx, ChainEvent, ChainState, Genesis, Tx};
use crate::consensus::{Block, DecisionCert, Proposal, Tendermint, Timeout, TmOut, Vote, VoteKind};
use crate::dealing::{
    self, Answer, Complaint, ComplaintKind, DealHeader, DealerVerdict, DealingEvidence,
    DealingSpec, DealingState, Dealt, Envelope, Received,
};
use crate::gauss::ShakeRng;
use crate::ibe::{IdentityKey, MasterPubKey, Mpk};
use crate::msg::{Hasher, Roster, Signed, ValidatorKeys};
use crate::params::{Mechanism, Setup};
use crate::release::{
    self, Certified, CombineError, EchoMsg, OffPolynomial, PoolError, PoolRecord, PoolShare,
    PoolState, PostedKey, PreMsg, RelMsg, VkMsg, WCert,
};
use crate::ring::{NttPoly, Poly, RingCtx};
use crate::shamir::{DecodeError, ShamirCtx};
use crate::v3s::{SessionId, SessionKind};
use pqtr_core::{Hash, keccak};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use zeroize::Zeroize;

/// Most transactions a validator keeps waiting for a block, and as many again that name a
/// session its chain state has not opened yet.
pub const MAX_PENDING_TXS: usize = 4096;

/// Most W-certificates from others that a validator decodes for one height. It needs none to
/// release (it certifies `w` from the ω it holds, and those are sent again); a certificate it
/// is sent saves it the wait, or carries a value other than the one it certified. Each decoding
/// is one chance of `m q^-3` for a row off the polynomial to pass the combinations, so the
/// number per height is bounded: `n - 2f` for ω, `n - 2f` for ζ per attempt, and this many.
pub const MAX_WCERT_DECODINGS: usize = 8;

/// A vote extension (spec §6 option (b)).
#[derive(Clone, Debug)]
pub enum Extension {
    Pre(Arc<Signed<PreMsg>>),
    Rel(Arc<Signed<RelMsg>>),
    Echo(Arc<Signed<EchoMsg>>),
    /// Bytes that are not a message at all.
    Opaque(Vec<u8>),
}

#[derive(Clone, Debug)]
pub struct VoteMsg {
    pub vote: Arc<Signed<Vote>>,
    pub ext: Option<Extension>,
}

#[derive(Clone, Debug)]
pub enum NetMsg {
    Proposal(Arc<Signed<Proposal>>),
    Vote(VoteMsg),
    Decision(Arc<DecisionCert>),
    Pre(Arc<Signed<PreMsg>>),
    WCert(Arc<WCert>),
    Echo(Arc<Signed<EchoMsg>>),
    Rel(Arc<Signed<RelMsg>>),
    Key(Arc<PostedKey>),
    /// A transaction for the next blocks.
    Tx(Tx),
    /// A dealer's envelope for the receiver, on the private channel between the two: round 1
    /// of a Prep session, or the same envelope again (consistency-liveness.md Rule 7).
    Envelope(Arc<Envelope>),
    /// Rule 7: the sender closed session `pool` without the receiver's envelope and asks for
    /// it again.
    Resend {
        pool: u64,
    },
}

#[derive(Clone, Debug)]
pub enum Out {
    Broadcast(NetMsg),
    /// To one validator.
    Send {
        to: usize,
        msg: NetMsg,
    },
    Timer(Timeout),
}

/// The public seeds of an epoch: `rho = H(chain, epoch, roster)`, `rho_a` and `rho_t` derived
/// from it. `a = H_a(rho_a)` and `t = H_t(rho_t)` are therefore fixed before any dealer deals,
/// and no message of the DKG can move them.
///
/// Seeds built from salts that the dealers commit and reveal (ENP24's pattern) would be fixed
/// only after the dealings: a corrupt dealer could then choose, with every honest dealing on
/// the channel, among up to `3^f` seeds (withdraw, reveal, or withhold its salt), and an honest
/// validator that saw a different set of reveals would compute its `vk` under another `a`,
/// which gives its long-term share away (theorem.md, "The order of the DKG").
pub fn public_seeds(setup: &Setup, roster: &Roster) -> (Hash, [u8; 32], [u8; 32]) {
    let rho = Hasher::new(b"c1v2/rho")
        .u64(setup.chain_id)
        .u64(setup.epoch)
        .hash(&roster.id)
        .finish();
    (
        rho,
        keccak(&[b"c1v2/rho_a", &rho]),
        keccak(&[b"c1v2/rho_t", &rho]),
    )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DkgError {
    /// Fewer than `n - f` dealers qualified.
    TooFewQualifiedDealers { have: usize, need: usize },
    /// This validator holds no share from a qualified dealer.
    MissingShare,
    /// A dealer whose shares this validator accepted has no verdict yet. `vk` is made only
    /// from a closed transcript.
    SessionOpen,
    /// No polynomial has `2f + 1` of the broadcast `vk_i` on it (yet).
    Mpk(DecodeError),
}

/// Signed evidence that a validator deviated.
#[derive(Clone, Debug)]
pub enum Evidence {
    Dealing(DealingSpec, DealingEvidence),
    Vk(OffPolynomial<VkMsg>),
    Omega(OffPolynomial<PreMsg>),
    Zeta(OffPolynomial<RelMsg>),
    /// Two signed echoes of one validator for one pool that differ.
    Echo(Arc<Signed<EchoMsg>>, Arc<Signed<EchoMsg>>),
    /// Two signed headers of one dealer for one session that differ (Rule 2).
    Headers(Arc<Signed<DealHeader>>, Arc<Signed<DealHeader>>),
}

impl Evidence {
    pub fn culprit(&self) -> usize {
        match self {
            Self::Dealing(_, e) => e.culprit(),
            Self::Vk(e) => e.culprit(),
            Self::Omega(e) => e.culprit(),
            Self::Zeta(e) => e.culprit(),
            Self::Echo(a, _) => a.signer,
            Self::Headers(a, _) => a.signer,
        }
    }

    /// Check the evidence from public data alone.
    pub fn verify(&self, setup: &Setup, shamir: &ShamirCtx, roster: &Roster) -> bool {
        match self {
            // The spec travels with the evidence only to name the session. Every shape in it
            // (blocks, rows, degree, dealers) must be the one this verifier derives itself.
            Self::Dealing(spec, e) => {
                let local = match spec.session.kind {
                    SessionKind::Dkg => DealingSpec::dkg(setup),
                    SessionKind::Prep => DealingSpec::prep(setup, spec.session.pool),
                };
                *spec == local && e.verify(&local, shamir, roster)
            }
            Self::Vk(e) => e.verify(setup, shamir, roster),
            Self::Omega(e) => e.verify(setup, shamir, roster),
            Self::Zeta(e) => e.verify(setup, shamir, roster),
            Self::Echo(a, b) => {
                a.signer == b.signer
                    && a.signer < setup.n
                    && a.body.pool == b.body.pool
                    && a.body != b.body
                    && a.verify(roster)
                    && b.verify(roster)
            }
            Self::Headers(a, b) => {
                a.signer == b.signer
                    && a.signer < setup.n
                    && a.body.session == b.body.session
                    && a.digest() != b.digest()
                    && a.verify(roster)
                    && b.verify(roster)
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Config {
    /// Carry ω and ζ of height `h` on the votes of `h + 1` (spec §6 option (b)).
    pub pipelined: bool,
    /// Combine keys locally from RelMsgs.
    pub combine: bool,
    /// Identities are a function of the height alone, so a sender can encrypt to a height
    /// before anything about it exists. The messages and their order are those of the content
    /// identities: ω, echo and ζ after the decision, on the pool the chain assigned. (Sending ω
    /// when the pool is dealt needs a pool bound to a height before the height is decided,
    /// which the chain's assignment rule does not give; IMPLEMENTATION_NOTES §slot-bound.)
    /// Every validator of a deployment has the same value: the chain's state uses it.
    pub slot_bound: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            pipelined: false,
            combine: true,
            slot_bound: false,
        }
    }
}

/// State-transition trace, for the tests that instrument the message layer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Trace {
    Decided {
        height: u64,
        block: Hash,
    },
    SentPre {
        height: u64,
        pool: u64,
        id: Vec<u8>,
    },
    SentRel {
        height: u64,
        pool: u64,
        id: Vec<u8>,
    },
    PoolRefused {
        height: u64,
        reason: PoolError,
    },
    /// A Prep session closed without a usable pool at this validator.
    PrepUnusable {
        pool: u64,
        reason: PrepError,
    },
    /// A pool that had closed without a share of some dealer was completed by envelopes that
    /// came later (Rule 7).
    PoolCompleted {
        pool: u64,
    },
}

/// Why a finished Prep session gave this validator no pool.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PrepError {
    /// Fewer than `f + 1` dealers qualified: no honest dealer is guaranteed. The pool does not
    /// exist for anyone.
    TooFewQualifiedDealers { have: usize, need: usize },
    /// The pool exists, but this validator holds no share from one of its qualified dealers.
    MissingShare,
    /// This validator has closed a session with this number before, or holds another record
    /// for it. A number is used once and a record is final.
    AlreadyDealt,
}

struct SessionRun {
    state: DealingState,
    /// Seed of this validator's own dealing in the session, if it is a dealer.
    deal_seed: Option<[u8; 32]>,
}

/// Long-term key share `([s']_i, [s]_i)`.
pub struct SkShare {
    pub s_prime: Poly,
    pub s: Poly,
}

impl Drop for SkShare {
    fn drop(&mut self) {
        self.s_prime.zeroize();
        self.s.zeroize();
    }
}

/// A pool whose session closed while this validator held no share of some qualified dealers:
/// the sum of the shares it does hold, and the dealers still missing (Rule 7).
struct PartialPool {
    agg: Vec<Vec<u64>>,
    missing: Vec<usize>,
    /// Dealers whose committed envelope came back and does not open to a valid share. They are
    /// not asked again.
    bad: Vec<usize>,
}

impl Drop for PartialPool {
    fn drop(&mut self) {
        for block in &mut self.agg {
            block.zeroize();
        }
    }
}

/// Release state of one attempt of a height: the pool the chain assigned to it
/// (consistency-liveness.md Rule 6).
#[derive(Default)]
pub struct Attempt {
    pub pool: u64,
    pub pres: BTreeMap<usize, Arc<Signed<PreMsg>>>,
    pub rels: BTreeMap<usize, Arc<Signed<RelMsg>>>,
    /// The value of the first W-certificate this validator verified, and that certificate.
    /// This is the value it echoes.
    pub w: Option<Poly>,
    pub wcert: Option<Arc<WCert>>,
    /// Signed echoes of a `w` digest for this pool, one per signer.
    pub echoes: BTreeMap<usize, Arc<Signed<EchoMsg>>>,
    pub my_echo: Option<Arc<Signed<EchoMsg>>>,
    /// The `w` that a quorum echoed and for which this validator holds a certificate it
    /// verified. ζ and the combiner use this value and no other.
    pub agreed_w: Option<Poly>,
    /// Values of other verified certificates, by digest, kept in case the quorum echoes one of
    /// them. At most four.
    other_w: BTreeMap<Hash, Poly>,
    /// Signers already convicted of two different echoes for this pool.
    echo_convicted: Vec<usize>,
    /// Signers whose repeated ω was answered since the last tick.
    replied: Vec<usize>,
    pub my_pre: Option<Arc<Signed<PreMsg>>>,
    pub my_rel: Option<Arc<Signed<RelMsg>>>,
    /// The ζ messages this validator decoded a key from, if it did.
    pub rel_cert: Vec<Arc<Signed<RelMsg>>>,
    pres_tried: usize,
    rels_tried: usize,
    /// The pool refused ζ for this attempt; do not ask again.
    rel_refused: bool,
}

/// Release state of one height.
#[derive(Default)]
pub struct HeightRelease {
    pub dc: Option<Arc<DecisionCert>>,
    pub id: Vec<u8>,
    /// One attempt per pool the chain assigned to this height, by pool number.
    pub attempts: BTreeMap<u64, Attempt>,
    /// A valid key for `id`: the first one this validator combined or was sent, and the
    /// chain's (`Done`, Rule 5) once a block this validator applied carries one.
    pub key: Option<IdentityKey>,
    /// W-certificates from others decoded for this height ([`MAX_WCERT_DECODINGS`]).
    wcert_decodings: usize,
    /// This validator has submitted `Done` for the height.
    done_sent: bool,
    /// Ticks this validator still lets pass before it submits `Done`.
    done_wait: u64,
}

impl HeightRelease {
    /// The first attempt. Pools are assigned in increasing number order.
    pub fn first(&self) -> &Attempt {
        self.attempts
            .values()
            .next()
            .expect("the chain assigned a pool to this height")
    }
}

pub struct Validator {
    pub setup: Setup,
    pub index: usize,
    pub config: Config,
    keys: ValidatorKeys,
    pub roster: Arc<Roster>,
    pub ring: Arc<RingCtx>,
    pub shamir: Arc<ShamirCtx>,
    seed: [u8; 32],
    /// Salt of this validator's certificate decoder ([`release::combination_seed`]). Private.
    decode_salt: Hash,
    sessions: BTreeMap<SessionId, SessionRun>,
    /// The public seeds of the epoch ([`public_seeds`]).
    dkg_rho: Hash,
    dkg_seeds: ([u8; 32], [u8; 32]),
    a: NttPoly,
    sk: Option<SkShare>,
    pub mpk: Option<Arc<Mpk>>,
    /// The chain's state as of the blocks this validator has decided and applied.
    pub chain: Option<ChainState>,
    pools: BTreeMap<u64, PoolState>,
    /// The record of every Prep session this validator has seen close with a pool.
    pool_records: BTreeMap<u64, PoolRecord>,
    /// Session numbers this validator has closed (Rule 1: a number is used once).
    closed: BTreeSet<u64>,
    /// Prep sessions this validator dealt in. It can deal the same envelopes again from its
    /// seed.
    dealt: BTreeSet<u64>,
    /// Envelopes addressed to this validator, by session and dealer, kept until the session
    /// closes or the share is taken.
    envelopes: BTreeMap<(u64, usize), Arc<Envelope>>,
    /// Pools closed here without a share of every qualified dealer (Rule 7).
    partial: BTreeMap<u64, PartialPool>,
    /// Requests to resend an envelope that this validator answered, by session and asker. One
    /// answer each: the channel delivers it.
    resent: BTreeSet<(u64, usize)>,
    /// Transactions this validator submitted that could still enter a block.
    my_txs: Vec<Tx>,
    /// Transactions for sessions this validator's chain state has not opened yet.
    early_txs: Vec<Tx>,
    /// ζ sent under the current master key.
    releases: u64,
    /// The `w` digest this validator echoed for each pool: one echo per pool, ever. This record
    /// must outlive the process ([`Self::echo_record`], [`Self::restart`]).
    echoed: BTreeMap<u64, Hash>,
    /// Pools this validator may have echoed for without a record of it: those that were
    /// assigned when it restarted without its echo record. It never echoes for them.
    echo_unknown: BTreeSet<u64>,
    pub tm: Tendermint,
    pub heights: BTreeMap<u64, HeightRelease>,
    /// ω, ζ and echoes for an attempt this validator does not know yet: the height is not
    /// decided here, or its chain state has not assigned the pool. One per signer and height.
    early_pres: BTreeMap<u64, BTreeMap<usize, Arc<Signed<PreMsg>>>>,
    early_rels: BTreeMap<u64, BTreeMap<usize, Arc<Signed<RelMsg>>>>,
    early_echoes: BTreeMap<u64, BTreeMap<usize, Arc<Signed<EchoMsg>>>>,
    /// ω and ζ waiting to ride on a vote of the next height (pipelined mode).
    ext_pre: BTreeMap<u64, Arc<Signed<PreMsg>>>,
    ext_rel: BTreeMap<u64, Arc<Signed<RelMsg>>>,
    ext_echo: BTreeMap<u64, Arc<Signed<EchoMsg>>>,
    /// `(height, round)` of the last precommit this validator sent.
    last_precommit: Option<(u64, u32)>,
    pub evidence: Vec<Evidence>,
    pub trace: Vec<Trace>,
    /// Certificate decodings this validator has run (vk, ω, ζ, received W-certificates). Each
    /// is one chance of `m q^-3` for a row off the polynomial to pass the combinations.
    pub decodings: u64,
}

impl Validator {
    pub fn new(
        setup: Setup,
        keys: ValidatorKeys,
        roster: Arc<Roster>,
        ring: Arc<RingCtx>,
        shamir: Arc<ShamirCtx>,
        seed: [u8; 32],
    ) -> Self {
        let index = keys.index;
        let (rho, rho_a, rho_t) = public_seeds(&setup, &roster);
        let a = ring.expand_a(&rho_a);
        Self {
            tm: Tendermint::new(&setup, &roster, index),
            setup,
            index,
            config: Config::default(),
            keys,
            roster,
            ring,
            shamir,
            decode_salt: keccak(&[b"c1v2/decode-salt", &seed]),
            seed,
            sessions: BTreeMap::new(),
            dkg_rho: rho,
            dkg_seeds: (rho_a, rho_t),
            a,
            sk: None,
            mpk: None,
            chain: None,
            pools: BTreeMap::new(),
            pool_records: BTreeMap::new(),
            closed: BTreeSet::new(),
            dealt: BTreeSet::new(),
            envelopes: BTreeMap::new(),
            partial: BTreeMap::new(),
            resent: BTreeSet::new(),
            my_txs: Vec::new(),
            early_txs: Vec::new(),
            releases: 0,
            echoed: BTreeMap::new(),
            echo_unknown: BTreeSet::new(),
            heights: BTreeMap::new(),
            early_pres: BTreeMap::new(),
            early_rels: BTreeMap::new(),
            early_echoes: BTreeMap::new(),
            ext_pre: BTreeMap::new(),
            ext_rel: BTreeMap::new(),
            ext_echo: BTreeMap::new(),
            last_precommit: None,
            evidence: Vec::new(),
            trace: Vec::new(),
            decodings: 0,
        }
    }

    /// This validator's keys. Only the simulator's adversary interface reads them, and only for
    /// corrupt validators.
    pub(crate) fn keys(&self) -> &ValidatorKeys {
        &self.keys
    }

    #[cfg(test)]
    pub(crate) fn decode_salt(&self) -> &Hash {
        &self.decode_salt
    }

    #[cfg(test)]
    pub(crate) fn sk_share(&self) -> Option<&SkShare> {
        self.sk.as_ref()
    }

    /// `a = H_a(rho_a)`, fixed by the epoch's public seeds.
    pub fn dkg_a(&self) -> &NttPoly {
        &self.a
    }

    pub fn pool_state(&self, pool: u64) -> Option<&PoolState> {
        self.pools.get(&pool)
    }

    /// The recorded qualified set of `pool`, once this validator has seen its Prep session close
    /// with a pool, itself or in the chain's state.
    pub fn pool_record(&self, pool: u64) -> Option<&PoolRecord> {
        self.pool_records.get(&pool)
    }

    /// ζ sent under the current master key.
    pub fn releases(&self) -> u64 {
        self.releases
    }

    /// The echo record: the digest this validator echoed for each pool. All honest ζ of a pool
    /// are under one `w` because an honest validator echoes one digest per pool, so this record
    /// must never be lost while the validator's signing key is in use. The crate has no storage
    /// layer: a deployment writes each entry to stable storage before the echo is sent (the
    /// entry is made before the signature, [`Self::send_echo`]) and hands the record back in
    /// [`Self::restart`].
    pub fn echo_record(&self) -> &BTreeMap<u64, Hash> {
        &self.echoed
    }

    /// The process restarted. `echo_record` is the record as read back from stable storage,
    /// or `None` if it could not be read.
    ///
    /// With the record, the validator goes on as before: a pool in it draws no further echo.
    /// Without it, the validator cannot know for which pools it echoed. It could have echoed
    /// only for a pool that its chain state had assigned, so it abstains, for good, from
    /// echoing for every pool that is assigned in its chain state now; pools assigned later
    /// are echoed as usual. An abstaining validator can cost a pool its echo quorum; the
    /// height is then given another pool (consistency-liveness.md Rule 3).
    ///
    /// This is sound if the chain state here has every block the validator had applied before
    /// it stopped. A deployment that restores the chain state from an older copy must bring it
    /// up to that block before the validator handles any ω or certificate; this crate cannot
    /// check that.
    pub fn restart(&mut self, echo_record: Option<BTreeMap<u64, Hash>>) {
        match echo_record {
            Some(record) => self.echoed = record,
            None => {
                self.echoed.clear();
                if let Some(chain) = &self.chain {
                    self.echo_unknown.extend(chain.assigned_pools());
                }
            }
        }
    }

    pub fn has_decided(&self, height: u64) -> bool {
        self.tm.decisions.contains_key(&height)
    }

    // ---------------------------------------------------------------- dealing sessions

    fn deal_seed(&self, session: &SessionId) -> [u8; 32] {
        keccak(&[b"c1v2/deal-seed", &self.seed, &session.bytes()])
    }

    fn session_mut(&mut self, spec: &DealingSpec) -> &mut SessionRun {
        self.sessions
            .entry(spec.session)
            .or_insert_with(|| SessionRun {
                state: DealingState::new(spec.clone()),
                deal_seed: None,
            })
    }

    /// The dealing of this validator in a session, a deterministic function of its seed. The
    /// validator does not store the dealing; it recomputes it to answer complaints.
    fn my_dealing(&self, spec: &DealingSpec, seed: &[u8; 32]) -> Dealt {
        let mut rng = ShakeRng::from_parts(&[b"c1v2/dealing", seed]);
        let secrets = dealing::sample_secrets(spec, &self.shamir, &mut rng);
        dealing::deal(spec, &self.shamir, &self.keys, &secrets, None, &mut rng)
    }

    /// Round 1 of a dealing session, for a dealer of that session.
    pub fn deal_round1(&mut self, spec: &DealingSpec) -> Dealt {
        assert!(spec.is_dealer(self.index));
        let seed = self.deal_seed(&spec.session);
        self.session_mut(spec).deal_seed = Some(seed);
        if spec.session.kind == SessionKind::Prep {
            self.dealt.insert(spec.session.pool);
        }
        self.my_dealing(spec, &seed)
    }

    /// Round 2 for one dealer: check its header and this validator's envelope.
    pub fn deal_round2(
        &mut self,
        spec: &DealingSpec,
        header: &Signed<DealHeader>,
        envelope: Option<&Envelope>,
    ) -> Option<Signed<Complaint>> {
        self.deal_round2_with(spec, header, envelope, true)
    }

    /// As [`Self::deal_round2`]. `check = false` skips the share checks; only the n = 2000
    /// measurement harness passes it (see `dealing::receive_without_share_check`).
    pub fn deal_round2_with(
        &mut self,
        spec: &DealingSpec,
        header: &Signed<DealHeader>,
        envelope: Option<&Envelope>,
        check: bool,
    ) -> Option<Signed<Complaint>> {
        let shamir = self.shamir.clone();
        let roster = self.roster.clone();
        self.session_mut(spec);
        let run = self.sessions.get_mut(&spec.session).unwrap();
        run.state
            .on_dealing_with(&shamir, &roster, &self.keys, header, envelope, check)
    }

    /// Round 2 for many dealers of one session at once, on up to `threads` threads: what
    /// [`Self::deal_round2`] returns for each dealing, in order. A validator that holds the
    /// dealings of a whole pool checks them this way (`par::available_threads()` for every
    /// core); the complaints and the state afterwards do not depend on `threads`.
    pub fn deal_round2_many(
        &mut self,
        spec: &DealingSpec,
        dealings: &[dealing::Incoming],
        threads: usize,
    ) -> Vec<Option<Signed<Complaint>>> {
        let shamir = self.shamir.clone();
        let roster = self.roster.clone();
        self.session_mut(spec);
        let run = self.sessions.get_mut(&spec.session).unwrap();
        run.state
            .on_dealings(&shamir, &roster, &self.keys, dealings, threads)
    }

    /// Round 3: answer the `Missing` complaints against this validator's dealing with the
    /// committed envelopes.
    pub fn deal_round3(
        &mut self,
        spec: &DealingSpec,
        complaints: &[Arc<Signed<Complaint>>],
    ) -> Vec<Signed<Answer>> {
        let Some(seed) = self.sessions.get(&spec.session).and_then(|r| r.deal_seed) else {
            return Vec::new();
        };
        let mine: Vec<Arc<Signed<Complaint>>> = complaints
            .iter()
            .filter(|c| {
                c.body.dealer == self.index && c.body.kind == dealing::ComplaintKind::Missing
            })
            .cloned()
            .collect();
        if mine.is_empty() {
            return Vec::new();
        }
        let dealt = self.my_dealing(spec, &seed);
        dealing::answer_complaints(spec, &self.roster, &self.keys, &dealt.envelopes, &mine)
    }

    /// Round 4: an answer to one of this validator's `Missing` complaints. Returns an `Open`
    /// complaint if the answered envelope is the committed one and is bad.
    pub fn deal_round4(
        &mut self,
        spec: &DealingSpec,
        header: &Signed<DealHeader>,
        answer: &Signed<Answer>,
    ) -> Option<Signed<Complaint>> {
        let shamir = self.shamir.clone();
        let roster = self.roster.clone();
        let run = self.sessions.get_mut(&spec.session)?;
        run.state
            .on_answer(&shamir, &roster, &self.keys, header, answer)
    }

    /// Judge one dealer from the broadcast messages about it and fold the result in.
    pub fn deal_settle(
        &mut self,
        spec: &DealingSpec,
        header: &Arc<Signed<DealHeader>>,
        complaints: &[Arc<Signed<Complaint>>],
        answers: &[Arc<Signed<Answer>>],
    ) -> DealerVerdict {
        let verdict = dealing::judge_dealer(
            spec,
            &self.shamir,
            &self.roster,
            header,
            complaints,
            answers,
        );
        self.deal_settle_with(spec, header.signer, &verdict);
        verdict
    }

    /// As [`Self::deal_settle`] with a verdict computed once for many validators. The verdict is
    /// a function of broadcast messages, so every validator computes the same one.
    pub fn deal_settle_with(&mut self, spec: &DealingSpec, dealer: usize, verdict: &DealerVerdict) {
        let shamir = self.shamir.clone();
        self.session_mut(spec);
        let run = self.sessions.get_mut(&spec.session).unwrap();
        if run.state.settled.contains(&dealer) {
            return;
        }
        run.state.settle(&shamir, dealer, verdict);
        for e in &verdict.evidence {
            self.evidence
                .push(Evidence::Dealing(spec.clone(), e.clone()));
        }
    }

    /// The dealers the transcript of an open session qualifies so far.
    pub fn qualified(&self, session: &SessionId) -> Vec<usize> {
        self.sessions
            .get(session)
            .map(|r| r.state.all_qualified())
            .unwrap_or_default()
    }

    /// DKG round 4, after every dealer is settled: aggregate the shares of the qualified dealers
    /// and broadcast `vk_i = [s']_i + a [s]_i`.
    ///
    /// This is the first message of an honest validator that depends on `a s + s'`. It is made
    /// only here, after the session's transcript has closed and the qualified set is final, so
    /// the corrupt dealers' part of the key is fixed before anything that depends on the honest
    /// part is visible (theorem.md, "The order of the DKG").
    pub fn dkg_round4(&mut self) -> Result<Signed<VkMsg>, DkgError> {
        let spec = DealingSpec::dkg(&self.setup);
        if self
            .sessions
            .get(&spec.session)
            .expect("DKG session ran")
            .state
            .has_open_verdicts()
        {
            return Err(DkgError::SessionOpen);
        }
        let run = self
            .sessions
            .remove(&spec.session)
            .expect("DKG session ran");
        let qualified = run.state.all_qualified();
        if !run.state.without_share.is_empty() {
            // An envelope of a qualified dealer did not reach this validator before the session
            // closed. It never publishes a vk computed from an incomplete share.
            return Err(DkgError::MissingShare);
        }
        // Spec §4 step 2: |V_dkg| >= n - f, so at least n - 2f qualified dealers are honest, and
        // `Setup::try_new` accepts a profile only if n - 2f >= `min_honest_dkg_dealers`, the
        // number of honest dealers its condition (C4) was evaluated for. With fewer qualified
        // dealers the key may have too little honest entropy: abort.
        let need = self.setup.n - self.setup.f;
        if qualified.len() < need {
            return Err(DkgError::TooFewQualifiedDealers {
                have: qualified.len(),
                need,
            });
        }
        let d = self.ring.d;
        let agg = run.state.into_aggregate();
        let s_prime = Poly(agg[0][..d].to_vec());
        let s = Poly(agg[0][d..].to_vec());
        let vk = self.ring.add(&s_prime, &self.ring.mul(&self.a, &s));
        self.sk = Some(SkShare { s_prime, s });
        Ok(Signed::sign(
            VkMsg {
                chain: self.setup.chain_id,
                epoch: self.setup.epoch,
                rho: self.dkg_rho,
                vk,
            },
            self.index,
            &self.keys.sig_sk,
        ))
    }

    /// DKG output (spec §4 step 5): `b = beta - P_B(0)` for the one polynomial of degree `<= f`
    /// that at least `2f + 1` broadcast `vk_i` lie on. Never interpolates a fixed subset.
    pub fn dkg_finish(&mut self, vks: &[Arc<Signed<VkMsg>>]) -> Result<(), DecodeError> {
        let rho = self.dkg_rho;
        let (rho_a, rho_t) = self.dkg_seeds;
        let reference = VkMsg {
            chain: self.setup.chain_id,
            epoch: self.setup.epoch,
            rho,
            vk: Poly(Vec::new()),
        };
        let pb0 = if self.setup.mech.on(Mechanism::MpkDecode) {
            self.decodings += 1;
            let c: Certified<VkMsg> = release::certify(
                &self.setup,
                &self.shamir,
                &self.roster,
                &reference,
                vks,
                &self.decode_salt,
            )?;
            for bad in &c.off {
                self.evidence.push(Evidence::Vk(OffPolynomial {
                    certificate: c.agree.clone(),
                    bad: bad.clone(),
                }));
            }
            c.value
        } else {
            // v1: interpolate the first t broadcast values, unchecked.
            let k = self.setup.degree() + 1;
            let mut first: Vec<&Arc<Signed<VkMsg>>> = vks.iter().collect();
            first.sort_by_key(|m| m.signer);
            first.truncate(k);
            let parties: Vec<usize> = first.iter().map(|m| m.signer).collect();
            let rows: Vec<&[u64]> = first.iter().map(|m| m.body.vk.0.as_slice()).collect();
            self.shamir
                .interpolate_at_zero(&parties, &rows)
                .ok_or(DecodeError::NotYetDecodable)?
        };
        let beta = self
            .ring
            .constant(self.ring.m.reduce_u64(self.setup.params.beta()));
        let b = self.ring.sub(&beta, &Poly(pb0));
        self.mpk = Some(Arc::new(Mpk::new(
            &self.ring,
            MasterPubKey { rho_a, rho_t, b },
        )));
        Ok(())
    }

    /// End of Prep for session `pool`, after every dealer with a header in its transcript is
    /// settled from that transcript.
    ///
    /// The pool exists only if at least `f + 1` dealers qualified. With at most `f` corrupt
    /// validators one of them is honest, whatever the timing of the session was: this is where
    /// "every pool has an honest dealer" comes from (spec §5). A validator that holds a share of
    /// every qualified dealer installs the pool. One that does not keeps the sum of the shares
    /// it holds and asks the missing dealers for their envelopes again (Rule 7). A session
    /// number is closed once here; a second transcript for it changes nothing (Rule 1).
    pub fn prep_finish(&mut self, pool: u64) -> Vec<Out> {
        let mut out = Vec::new();
        let spec = DealingSpec::prep(&self.setup, pool);
        let Some(run) = self.sessions.remove(&spec.session) else {
            return out;
        };
        let qualified = run.state.all_qualified();
        let need = self.setup.prep_min_qualified();
        let refusal = if !self.closed.insert(pool) {
            Some(PrepError::AlreadyDealt)
        } else if qualified.len() < need {
            Some(PrepError::TooFewQualifiedDealers {
                have: qualified.len(),
                need,
            })
        } else if self
            .pool_records
            .get(&pool)
            .is_some_and(|r| r.qualified != qualified)
        {
            // Rule 2: the record read from the chain is final. Nothing is signed under another.
            Some(PrepError::AlreadyDealt)
        } else {
            None
        };
        if let Some(reason) = refusal {
            self.trace.push(Trace::PrepUnusable { pool, reason });
            return out;
        }
        self.pool_records
            .entry(pool)
            .or_insert(PoolRecord { pool, qualified });
        let missing = run.state.without_share.clone();
        let agg = run.state.into_aggregate();
        if !missing.is_empty() {
            self.trace.push(Trace::PrepUnusable {
                pool,
                reason: PrepError::MissingShare,
            });
            self.partial.insert(
                pool,
                PartialPool {
                    agg,
                    missing,
                    bad: Vec::new(),
                },
            );
            self.try_late_envelopes(pool, &mut out);
            self.request_envelopes(pool, &mut out);
            return out;
        }
        self.install_pool(pool, agg, &mut out);
        out
    }

    /// Install a pool this validator holds every qualified share of. If the chain assigned it
    /// to a height that was decided while the pool was missing, ω is sent now.
    fn install_pool(&mut self, pool: u64, agg: Vec<Vec<u64>>, out: &mut Vec<Out>) {
        let d = self.ring.d;
        let share = PoolShare {
            p0: Poly(agg[0][..d].to_vec()),
            p1: Poly(agg[0][d..].to_vec()),
            p3: Poly(agg[1].clone()),
        };
        self.pools.insert(pool, PoolState::Unused(share));
        if !self.setup.mech.on(Mechanism::LateOmega) {
            return;
        }
        let Some(height) = self.chain.as_ref().and_then(|c| c.height_of_pool(pool)) else {
            return;
        };
        if let Some(at) = self
            .heights
            .get_mut(&height)
            .and_then(|hr| hr.attempts.get_mut(&pool))
        {
            at.rel_refused = false;
        }
        self.send_pre(height, pool, false, out);
        self.progress(height, pool, out);
    }

    // ---------------------------------------------------------------- late envelopes (Rule 7)

    /// Ask the dealers whose share of a closed pool is missing here to send their envelope
    /// again.
    fn request_envelopes(&self, pool: u64, out: &mut Vec<Out>) {
        if !self.setup.mech.on(Mechanism::LateEnvelope) {
            return;
        }
        let Some(p) = self.partial.get(&pool) else {
            return;
        };
        for &j in p
            .missing
            .iter()
            .filter(|j| !p.bad.contains(j) && **j != self.index)
        {
            out.push(Out::Send {
                to: j,
                msg: NetMsg::Resend { pool },
            });
        }
    }

    /// A validator asks for its envelope of a session this validator dealt in. The answer is
    /// the committed envelope, the message of round 1: a ciphertext under the key of the pair,
    /// which an answer to a `Missing` complaint would publish to everyone. One answer per
    /// asker and session (the dealing is computed again from its seed for it); none once this
    /// validator has consumed the pool.
    fn on_resend(&mut self, from: usize, pool: u64, out: &mut Vec<Out>) {
        if !self.setup.mech.on(Mechanism::LateEnvelope)
            || from >= self.setup.n
            || from == self.index
            || !self.dealt.contains(&pool)
            || matches!(self.pools.get(&pool), Some(PoolState::Consumed { .. }))
            || !self.resent.insert((pool, from))
        {
            return;
        }
        let spec = DealingSpec::prep(&self.setup, pool);
        let seed = self.deal_seed(&spec.session);
        let dealt = self.my_dealing(&spec, &seed);
        if let Some(env) = dealt.envelopes.get(from) {
            out.push(Out::Send {
                to: from,
                msg: NetMsg::Envelope(Arc::new(env.clone())),
            });
        }
    }

    /// An envelope addressed to this validator. Whoever hands it over, it counts only as the
    /// envelope its dealer's header commits to ([`dealing::receive`]).
    fn on_envelope(&mut self, env: &Arc<Envelope>, out: &mut Vec<Out>) {
        let (pool, from) = (env.session.pool, env.dealer);
        if env.recipient != self.index
            || env.session != chain::session_id(&self.setup, pool)
            || !self.setup.committee(pool).contains(&from)
        {
            return;
        }
        if self
            .partial
            .get(&pool)
            .is_some_and(|p| p.missing.contains(&from) && !p.bad.contains(&from))
        {
            self.envelopes.insert((pool, from), env.clone());
            self.try_late_envelopes(pool, out);
            return;
        }
        // Round 1 of a session that is open here, or that this validator's chain state will
        // open with one of the next blocks.
        let Some(chain) = &self.chain else {
            return;
        };
        let ahead = chain.next_session() + 8 * self.setup.chain.open_per_block.max(1);
        if chain.session(pool).is_some() || (pool >= chain.next_session() && pool < ahead) {
            self.envelopes
                .entry((pool, from))
                .or_insert_with(|| env.clone());
        }
    }

    /// Rule 7: take the shares of the envelopes that came after the close of `pool`. Each is
    /// checked against its dealer's header as the chain recorded it, exactly as in round 2. The
    /// record does not change: a committed envelope that fails the check is evidence against
    /// its dealer and nothing else.
    fn try_late_envelopes(&mut self, pool: u64, out: &mut Vec<Out>) {
        let Some(headers) = self
            .chain
            .as_ref()
            .and_then(|c| c.pool(pool))
            .map(|p| p.headers.clone())
        else {
            return;
        };
        let Some(missing) = self.partial.get(&pool).map(|p| p.missing.clone()) else {
            return;
        };
        let spec = DealingSpec::prep(&self.setup, pool);
        for j in missing {
            let Some(header) = headers.get(&j) else {
                continue;
            };
            let Some(env) = self.envelopes.remove(&(pool, j)) else {
                continue;
            };
            let p = self.partial.get_mut(&pool).expect("checked above");
            match dealing::receive(
                &spec,
                &self.shamir,
                &self.roster,
                &self.keys,
                header,
                Some(&env),
            ) {
                Received::Accepted(shares) => {
                    for (agg, share) in p.agg.iter_mut().zip(&shares) {
                        for (a, &s) in agg.iter_mut().zip(share) {
                            *a = self.shamir.m.add(*a, s);
                        }
                    }
                    p.missing.retain(|x| *x != j);
                }
                Received::Complain(kind @ ComplaintKind::Open { .. }) => {
                    p.bad.push(j);
                    let complaint = Arc::new(Signed::sign(
                        Complaint {
                            session: spec.session,
                            complainer: self.index,
                            dealer: j,
                            kind,
                        },
                        self.index,
                        &self.keys.sig_sk,
                    ));
                    self.evidence.push(Evidence::Dealing(
                        spec.clone(),
                        DealingEvidence::BadDealing {
                            header: header.clone(),
                            complaint,
                        },
                    ));
                }
                Received::Complain(ComplaintKind::Missing) | Received::HeaderInvalid => {}
            }
        }
        if self
            .partial
            .get(&pool)
            .is_some_and(|p| p.missing.is_empty())
        {
            let mut p = self.partial.remove(&pool).expect("checked above");
            let agg = std::mem::take(&mut p.agg);
            self.trace.push(Trace::PoolCompleted { pool });
            self.install_pool(pool, agg, out);
        }
    }

    // ---------------------------------------------------------------- the chain

    /// The state before the first block. Every validator of a deployment is given the same one.
    /// The pools of the sessions that ran before the first block are its stock; their records
    /// are read from it by a validator that has not closed such a session itself.
    pub fn chain_genesis(&mut self, genesis: &Genesis) -> Vec<Out> {
        let mut out = Vec::new();
        if self.chain.is_some() {
            return out;
        }
        assert_eq!(
            genesis.slot_identities, self.config.slot_bound,
            "one identity function per deployment"
        );
        for p in &genesis.stock {
            self.pool_records
                .entry(p.record.pool)
                .or_insert_with(|| p.record.clone());
        }
        self.chain = Some(ChainState::new(self.setup, genesis));
        // Envelopes that came back before this validator could read the headers.
        let partial: Vec<u64> = self.partial.keys().copied().collect();
        for pool in partial {
            self.try_late_envelopes(pool, &mut out);
        }
        out
    }

    /// The key of the identity of `height` that the chain recorded (Rule 5): the one key every
    /// reader of the chain uses for that identity.
    pub fn agreed_key(&self, height: u64) -> Option<&IdentityKey> {
        self.chain.as_ref()?.done_key(height)
    }

    /// Hand a transaction to the proposers: keep it for this validator's own proposals and send
    /// it to everyone.
    fn submit(&mut self, tx: Tx, out: &mut Vec<Out>) {
        let d = tx.digest();
        if !self.tm.pending_txs.iter().any(|t| t.digest() == d) {
            self.tm.pending_txs.push(tx.clone());
        }
        self.my_txs.push(tx.clone());
        out.push(Out::Broadcast(NetMsg::Tx(tx)));
    }

    /// A transaction from another validator. It is kept for this validator's proposals if its
    /// signature (or its key) verifies and the chain state could still count it.
    fn on_tx(&mut self, tx: &Tx) {
        let Some(chain) = &self.chain else {
            return;
        };
        if !chain.admits(tx) {
            // Its session may open with a block this validator has not applied yet.
            let ahead = chain.next_session() + 8 * self.setup.chain.open_per_block.max(1);
            if tx
                .session()
                .is_some_and(|s| s >= chain.next_session() && s < ahead)
                && self.early_txs.len() < MAX_PENDING_TXS
            {
                self.early_txs.push(tx.clone());
            }
            return;
        }
        self.admit_tx(tx);
    }

    fn admit_tx(&mut self, tx: &Tx) {
        let d = tx.digest();
        if self.tm.pending_txs.len() >= MAX_PENDING_TXS
            || self.tm.pending_txs.iter().any(|t| t.digest() == d)
        {
            return;
        }
        // Verified before it is kept: a copy with a bad signature has the digest of the real
        // transaction and must not take its place.
        let valid = match tx {
            Tx::Header(m) => m.verify(&self.roster),
            Tx::Complaint(m) => m.verify(&self.roster),
            Tx::Answer(m) => m.verify(&self.roster),
            Tx::Done(k) => self
                .mpk
                .as_ref()
                .is_some_and(|mpk| k.verify(&self.setup, &self.ring, mpk).is_some()),
        };
        if valid {
            self.tm.pending_txs.push(tx.clone());
        }
    }

    /// Apply a decided block to the chain state and act on what changed.
    ///
    /// The state function needs the master key (it judges `Done`). A validator without one
    /// applies no block, and so sends no transaction, no ω and no ζ: it cannot know which pool
    /// belongs to which height.
    fn apply_block(&mut self, block: &Block, out: &mut Vec<Out>) {
        let Some(mpk) = self.mpk.clone() else {
            return;
        };
        let Some(chain) = self.chain.as_mut() else {
            return;
        };
        if chain.next_height() != block.height {
            return;
        }
        let ctx = ChainCtx {
            ring: &self.ring,
            shamir: &self.shamir,
            roster: &self.roster,
            mpk: &mpk,
        };
        let events = chain.apply(&ctx, block);
        for ev in events {
            match ev {
                ChainEvent::TwoHeaders(a, b) => self.evidence.push(Evidence::Headers(a, b)),
                ChainEvent::Opened { session } => self.session_round1(session, out),
                ChainEvent::Closed {
                    session,
                    verdicts,
                    record,
                } => self.session_close(session, &verdicts, record, out),
                ChainEvent::Assigned { height, pool, .. } => {
                    self.open_attempt(height, pool, height == block.height, out)
                }
                ChainEvent::Done { height } => self.on_done(height),
            }
        }
        self.session_rounds(block.height, out);
        // Transactions that a block has included, or that no block can count any more.
        let chain = self.chain.as_ref().expect("checked above");
        self.tm.pending_txs.retain(|tx| chain.admits(tx));
        self.my_txs.retain(|tx| chain.admits(tx));
        let early = std::mem::take(&mut self.early_txs);
        for tx in early {
            self.on_tx(&tx);
        }
    }

    /// Round 1 of a session the chain opened with the block just applied: a committee member
    /// publishes its header and sends each validator its envelope.
    fn session_round1(&mut self, session: u64, out: &mut Vec<Out>) {
        let spec = DealingSpec::prep(&self.setup, session);
        if !spec.is_dealer(self.index) {
            return;
        }
        let dealt = self.deal_round1(&spec);
        for (i, env) in dealt.envelopes.iter().enumerate() {
            let env = Arc::new(env.clone());
            if i == self.index {
                self.envelopes.insert((session, i), env);
            } else {
                out.push(Out::Send {
                    to: i,
                    msg: NetMsg::Envelope(env),
                });
            }
        }
        self.submit(Tx::Header(Arc::new(dealt.header)), out);
    }

    /// Rounds 2 to 4 of the open sessions (Rule 2), run when the block that ends the previous
    /// round is applied: with a session opened at `o`, round 2 at `o + R` on the headers the
    /// chain counted, round 3 at `o + 2R` on the `Missing` complaints it counted, round 4 at
    /// `o + 3R` on the answers.
    fn session_rounds(&mut self, height: u64, out: &mut Vec<Out>) {
        let r = self.setup.chain.round;
        let Some(chain) = &self.chain else {
            return;
        };
        let due: Vec<(chain::Session, u64)> = chain
            .open_sessions()
            .filter(|s| height > s.opened && (height - s.opened).is_multiple_of(r))
            .map(|s| (s.clone(), (height - s.opened) / r))
            .collect();
        for (s, round) in due {
            let spec = DealingSpec::prep(&self.setup, s.number);
            match round {
                1 => {
                    let envs: Vec<Option<Arc<Envelope>>> = s
                        .headers
                        .keys()
                        .map(|j| self.envelopes.get(&(s.number, *j)).cloned())
                        .collect();
                    let incoming: Vec<dealing::Incoming> = s
                        .headers
                        .values()
                        .zip(&envs)
                        .map(|(h, e)| (&**h, e.as_deref()))
                        .collect();
                    let complaints =
                        self.deal_round2_many(&spec, &incoming, crate::par::available_threads());
                    for c in complaints.into_iter().flatten() {
                        self.submit(Tx::Complaint(Arc::new(c)), out);
                    }
                }
                2 => {
                    for a in self.deal_round3(&spec, &s.complaints) {
                        self.submit(Tx::Answer(Arc::new(a)), out);
                    }
                }
                3 => {
                    for a in &s.answers {
                        if a.body.envelope.recipient != self.index {
                            continue;
                        }
                        let Some(header) = s.headers.get(&a.signer) else {
                            continue;
                        };
                        if let Some(c) = self.deal_round4(&spec, header, a) {
                            self.submit(Tx::Complaint(Arc::new(c)), out);
                        }
                    }
                }
                _ => {}
            }
        }
    }

    /// The close of a session (Rule 2): fold in the chain's verdict on every dealer and finish.
    fn session_close(
        &mut self,
        session: u64,
        verdicts: &BTreeMap<usize, DealerVerdict>,
        record: Option<PoolRecord>,
        out: &mut Vec<Out>,
    ) {
        let spec = DealingSpec::prep(&self.setup, session);
        self.session_mut(&spec);
        for (&dealer, verdict) in verdicts {
            self.deal_settle_with(&spec, dealer, verdict);
        }
        if let Some(record) = record {
            self.pool_records.entry(session).or_insert(record);
        }
        out.extend(self.prep_finish(session));
        self.envelopes.retain(|(s, _), _| *s != session);
    }

    /// The chain assigned `pool` to `height` (Rule 3): open the attempt, take in what arrived
    /// for it before this validator saw the assignment, and send ω.
    fn open_attempt(&mut self, height: u64, pool: u64, at_decision: bool, out: &mut Vec<Out>) {
        let hr = self.heights.entry(height).or_default();
        hr.attempts.entry(pool).or_insert_with(|| Attempt {
            pool,
            ..Default::default()
        });
        let mut pres = Vec::new();
        if let Some(buf) = self.early_pres.get_mut(&height) {
            buf.retain(|_, m| {
                m.body.pool != pool || {
                    pres.push(m.clone());
                    false
                }
            });
        }
        let mut rels = Vec::new();
        if let Some(buf) = self.early_rels.get_mut(&height) {
            buf.retain(|_, m| {
                m.body.pool != pool || {
                    rels.push(m.clone());
                    false
                }
            });
        }
        let mut echoes = Vec::new();
        if let Some(buf) = self.early_echoes.get_mut(&height) {
            buf.retain(|_, m| {
                m.body.pool != pool || {
                    echoes.push(m.clone());
                    false
                }
            });
        }
        for m in pres {
            self.accept_pre(m);
        }
        for m in rels {
            self.accept_rel(m);
        }
        for m in echoes {
            self.accept_echo(m);
        }
        self.send_pre(height, pool, at_decision, out);
        self.progress(height, pool, out);
    }

    /// `Done(height, key)` is in a block (Rule 5): that key is the key of the identity from
    /// now on, whatever key this validator held before.
    fn on_done(&mut self, height: u64) {
        let key = self
            .chain
            .as_ref()
            .and_then(|c| c.done_key(height))
            .cloned();
        let Some(hr) = self.heights.get_mut(&height) else {
            return;
        };
        hr.key = key;
        // The pools of the height's attempts are assigned once and never used again. What this
        // validator still holds of them is erased; no ζ is sent for them any more.
        for &pool in hr.attempts.keys() {
            if matches!(
                self.pools.get(&pool),
                Some(PoolState::Unused(_) | PoolState::Locked { .. })
            ) {
                self.pools
                    .insert(pool, PoolState::Consumed { id: hr.id.clone() });
            }
            self.partial.remove(&pool);
        }
        self.early_pres.remove(&height);
        self.early_rels.remove(&height);
        self.early_echoes.remove(&height);
    }

    /// This validator holds a valid key for a decided height. One validator, chosen by the
    /// height, submits `Done` at once; each of the others lets one more tick pass than the one
    /// before it, and submits only if no `Done` for the height has reached it by then. So a
    /// height normally costs one posted key on the wire, and at most `f + 1` ticks pass before
    /// an honest validator submits.
    fn key_obtained(&mut self, height: u64, out: &mut Vec<Out>) {
        let n = self.setup.n as u64;
        let Some(hr) = self.heights.get_mut(&height) else {
            return;
        };
        let wait = (self.index as u64 + n - height % n) % n;
        hr.done_wait = wait;
        if wait == 0 {
            self.submit_done(height, out);
        }
    }

    fn submit_done(&mut self, height: u64, out: &mut Vec<Out>) {
        let Some(chain) = &self.chain else {
            return;
        };
        // No identity in the chain state: the height is done, or its block is not applied here.
        if chain.identity(height).is_none()
            || self
                .tm
                .pending_txs
                .iter()
                .any(|t| matches!(t, Tx::Done(k) if k.height == height))
        {
            return;
        }
        let Some(hr) = self.heights.get_mut(&height) else {
            return;
        };
        let Some(key) = hr.key.as_ref().filter(|_| !hr.done_sent) else {
            return;
        };
        let posted = PostedKey {
            height,
            id: hr.id.clone(),
            bytes: key.to_posted_bytes(&self.ring),
        };
        hr.done_sent = true;
        self.submit(Tx::Done(Arc::new(posted)), out);
    }

    // ---------------------------------------------------------------- release

    fn identity_of(&self, height: u64, block: &Block) -> Vec<u8> {
        if self.config.slot_bound {
            release::slot_identity(&self.setup, height)
        } else {
            release::identity(&self.setup, height, &block.outcome())
        }
    }

    /// The pool the chain's state gives `height` first: the one it assigned, or, for the height
    /// of the next block when nothing else waits, the head of the ready queue. Only the
    /// switched-off mechanisms of the regression tests ask before the assignment exists.
    fn expected_pool(&self, height: u64) -> Option<u64> {
        let chain = self.chain.as_ref()?;
        if let Some((_, a)) = chain.attempts(height).next() {
            return Some(a.pool);
        }
        (chain.next_height() == height && chain.demand().next().is_none())
            .then(|| chain.ready().next())
            .flatten()
    }

    /// Spec §7 steps 2-5: bind `pool` to `id` and compute ω.
    pub(crate) fn make_pre(
        &mut self,
        height: u64,
        pool: u64,
        id: &[u8],
        dc_digest: Hash,
    ) -> Result<Arc<Signed<PreMsg>>, PoolError> {
        let relock = !self.setup.mech.on(Mechanism::OneIdentityPerPool);
        let pool_rec = match self.pool_records.get(&pool) {
            Some(r) => r.digest(&self.setup),
            None => return Err(PoolError::NoPool),
        };
        let state = self.pools.remove(&pool).ok_or(PoolError::NoPool)?;
        let (share, result) = match state {
            PoolState::Unused(share) => (Some(share), Ok(())),
            PoolState::Locked { id: bound, share } if bound == id || relock => {
                (Some(share), Ok(()))
            }
            PoolState::Locked { id: bound, share } => {
                self.pools
                    .insert(pool, PoolState::Locked { id: bound, share });
                (None, Err(PoolError::LockedToOther))
            }
            PoolState::Consumed { id: bound } => {
                self.pools.insert(pool, PoolState::Consumed { id: bound });
                (None, Err(PoolError::Consumed))
            }
        };
        result?;
        let share = share.unwrap();
        let ring = &self.ring;
        let a = &self.a;
        let h_id = ring.expand_h_id(id);
        let omega = ring.add(
            &share.p0,
            &ring.add(&ring.mul(a, &share.p1), &ring.mul(&h_id, &share.p3)),
        );
        self.pools.insert(
            pool,
            PoolState::Locked {
                id: id.to_vec(),
                share,
            },
        );
        Ok(Arc::new(Signed::sign(
            PreMsg {
                height,
                pool,
                id: id.to_vec(),
                dc_digest,
                pool_rec,
                omega,
            },
            self.index,
            &self.keys.sig_sk,
        )))
    }

    /// Spec §8: with `w` agreed, compute ζ and erase the pool share. Called for an attempt
    /// only, and an attempt exists only for a pool the chain's state assigned to the height
    /// ([`Self::open_attempt`], Rule 6). The chain makes no assignment beyond the release
    /// budget of the master key (Rule 3), so the budget needs no count here.
    fn make_rel(
        &mut self,
        height: u64,
        pool: u64,
        id: &[u8],
        dc_digest: Hash,
        w: &Poly,
    ) -> Result<Arc<Signed<RelMsg>>, PoolError> {
        // A validator whose DKG ended in an error (`dkg_round4` or `dkg_finish`) has no share
        // or no key. Checked before the pool is taken out, so the pool state is not lost.
        if self.mpk.is_none() || self.sk.is_none() {
            return Err(PoolError::NoMasterKey);
        }
        let state = self.pools.remove(&pool).ok_or(PoolError::NoPool)?;
        let share = match state {
            PoolState::Locked { id: bound, share } if bound == id => share,
            PoolState::Unused(share) => share,
            PoolState::Locked { id: bound, share } => {
                self.pools
                    .insert(pool, PoolState::Locked { id: bound, share });
                return Err(PoolError::LockedToOther);
            }
            PoolState::Consumed { id: bound } => {
                self.pools.insert(pool, PoolState::Consumed { id: bound });
                return Err(PoolError::Consumed);
            }
        };
        let ring = &self.ring;
        let mpk = self.mpk.as_ref().expect("checked above");
        let sk = self.sk.as_ref().expect("checked above");
        let (c0, _c1) = ring.decomp(&ring.sub(&mpk.t, w));
        let z1 = ring.add(&share.p1, &ring.mul(&ring.ntt(&sk.s), &c0));
        let z3 = share.p3.clone();
        drop(share);
        self.pools
            .insert(pool, PoolState::Consumed { id: id.to_vec() });
        self.releases += 1;
        Ok(Arc::new(Signed::sign(
            RelMsg {
                height,
                pool,
                id: id.to_vec(),
                dc_digest,
                wc_digest: release::w_digest(height, pool, id, w),
                z1,
                z3,
            },
            self.index,
            &self.keys.sig_sk,
        )))
    }

    /// Whether this validator's chain state has `Done` for `height`.
    fn is_done(&self, height: u64) -> bool {
        self.chain.as_ref().is_some_and(|c| c.is_done(height))
    }

    /// Spec §7 and Rule 6: send ω for an attempt, that is for a pool this validator's chain
    /// state assigned to a height it has decided. Called when the assignment is read from a
    /// block, and again when the pool arrives after that (once the height is done the pool is
    /// erased and does not arrive). `may_ride` lets the message travel on the next height's
    /// prevote in the pipelined mode.
    fn send_pre(&mut self, height: u64, pool: u64, may_ride: bool, out: &mut Vec<Out>) {
        let Some(hr) = self.heights.get(&height) else {
            return;
        };
        let Some(dc) = hr.dc.clone() else {
            return;
        };
        if hr.attempts.get(&pool).is_none_or(|at| at.my_pre.is_some()) {
            return;
        }
        let id = hr.id.clone();
        match self.make_pre(height, pool, &id, dc.digest()) {
            Ok(pre) => {
                self.trace.push(Trace::SentPre {
                    height,
                    pool,
                    id: id.clone(),
                });
                let at = self
                    .heights
                    .get_mut(&height)
                    .unwrap()
                    .attempts
                    .get_mut(&pool)
                    .unwrap();
                at.pres.insert(self.index, pre.clone());
                at.my_pre = Some(pre.clone());
                if may_ride
                    && self.config.pipelined
                    && self.tm.is_running()
                    && self.tm.height == height + 1
                {
                    self.ext_pre.insert(height, pre);
                } else {
                    out.push(Out::Broadcast(NetMsg::Pre(pre)));
                }
            }
            Err(reason) => self.trace.push(Trace::PoolRefused { height, reason }),
        }
    }

    fn on_decided(&mut self, dc: Arc<DecisionCert>, out: &mut Vec<Out>) {
        let height = dc.height;
        self.trace.push(Trace::Decided {
            height,
            block: dc.block.id(),
        });
        let id = self.identity_of(height, &dc.block);
        let hr = self.heights.entry(height).or_default();
        hr.id = id;
        hr.dc = Some(dc.clone());
        // Extensions that were waiting for a vote of this height and never got one.
        if height > 0 {
            if let Some(pre) = self.ext_pre.remove(&(height - 1)) {
                out.push(Out::Broadcast(NetMsg::Pre(pre)));
            }
            if let Some(rel) = self.ext_rel.remove(&(height - 1)) {
                out.push(Out::Broadcast(NetMsg::Rel(rel)));
            }
            if let Some(echo) = self.ext_echo.remove(&(height - 1)) {
                out.push(Out::Broadcast(NetMsg::Echo(echo)));
            }
        }
        // The block's transactions, the closes, the assignments (which send ω and take in the
        // messages that arrived before this validator decided) and the opens.
        self.apply_block(&dc.block, out);
    }

    /// Store a PreMsg of an attempt this validator knows: the height is decided here and the
    /// chain assigned the pool to it.
    fn accept_pre(&mut self, m: Arc<Signed<PreMsg>>) {
        let (height, pool) = (m.body.height, m.body.pool);
        let d = self.ring.d;
        let Some(rec) = self.pool_records.get(&pool).map(|r| r.digest(&self.setup)) else {
            return;
        };
        let Some(hr) = self.heights.get_mut(&height) else {
            return;
        };
        let Some(at) = hr.attempts.get_mut(&pool) else {
            return;
        };
        if m.signer >= self.setup.n
            || at.pres.contains_key(&m.signer)
            || m.body.id != hr.id
            || m.body.pool_rec != rec
            || m.body.omega.0.len() != d
            || !m.verify(&self.roster)
        {
            return;
        }
        at.pres.insert(m.signer, m.clone());
        // A value that arrives after w is certified is still checked against the polynomial.
        if let Some(wc) = at.wcert.clone() {
            if release::on_certified_polynomial(
                &self.setup,
                &self.shamir,
                &self.roster,
                &wc.pres,
                &m,
            ) == Some(false)
            {
                self.evidence.push(Evidence::Omega(OffPolynomial {
                    certificate: wc.pres.clone(),
                    bad: m,
                }));
            }
        }
    }

    fn accept_rel(&mut self, m: Arc<Signed<RelMsg>>) {
        let (height, pool) = (m.body.height, m.body.pool);
        let d = self.ring.d;
        let Some(hr) = self.heights.get_mut(&height) else {
            return;
        };
        let Some(at) = hr.attempts.get_mut(&pool) else {
            return;
        };
        if m.signer >= self.setup.n
            || at.rels.contains_key(&m.signer)
            || m.body.id != hr.id
            || m.body.z1.0.len() != d
            || m.body.z3.0.len() != d
            || !m.verify(&self.roster)
        {
            return;
        }
        at.rels.insert(m.signer, m.clone());
        if !at.rel_cert.is_empty() {
            let cert = at.rel_cert.clone();
            if release::on_certified_polynomial(&self.setup, &self.shamir, &self.roster, &cert, &m)
                == Some(false)
            {
                self.evidence.push(Evidence::Zeta(OffPolynomial {
                    certificate: cert,
                    bad: m,
                }));
            }
        }
    }

    /// Store a signed echo of an attempt this validator knows.
    fn accept_echo(&mut self, m: Arc<Signed<EchoMsg>>) {
        let (height, pool) = (m.body.height, m.body.pool);
        let Some(hr) = self.heights.get_mut(&height) else {
            return;
        };
        let Some(at) = hr.attempts.get_mut(&pool) else {
            return;
        };
        if m.signer >= self.setup.n || m.body.id != hr.id {
            return;
        }
        if let Some(first) = at.echoes.get(&m.signer) {
            // A second echo of one signer for the pool counts for nothing. If it differs from
            // the first, the two signatures convict the signer.
            if first.body != m.body
                && !at.echo_convicted.contains(&m.signer)
                && m.verify(&self.roster)
            {
                at.echo_convicted.push(m.signer);
                self.evidence.push(Evidence::Echo(first.clone(), m));
            }
            return;
        }
        if !m.verify(&self.roster) {
            return;
        }
        at.echoes.insert(m.signer, m);
    }

    /// Echo the digest of the first `w` this validator certified for `pool`. One echo per
    /// pool: a second certificate, for whatever value, draws none. The digest is recorded in
    /// `echoed` before the signature is made; a deployment writes that record to stable storage
    /// first, so that a restart cannot produce a second echo for the pool.
    fn send_echo(&mut self, height: u64, pool: u64, out: &mut Vec<Out>) {
        let Some(hr) = self.heights.get(&height) else {
            return;
        };
        let Some(w) = hr.attempts.get(&pool).and_then(|at| at.w.as_ref()) else {
            return;
        };
        if self.echoed.contains_key(&pool) {
            return;
        }
        if self.echo_unknown.contains(&pool) {
            return;
        }
        let w_digest = release::w_digest(height, pool, &hr.id, w);
        self.echoed.insert(pool, w_digest);
        let echo = Arc::new(Signed::sign(
            EchoMsg {
                height,
                pool,
                id: hr.id.clone(),
                w_digest,
            },
            self.index,
            &self.keys.sig_sk,
        ));
        let at = self
            .heights
            .get_mut(&height)
            .unwrap()
            .attempts
            .get_mut(&pool)
            .unwrap();
        at.echoes.insert(self.index, echo.clone());
        at.my_echo = Some(echo.clone());
        // Pipelined: the echo rides on this validator's next precommit of height + 1, unless
        // that precommit has already gone out.
        let can_ride = self.config.pipelined
            && self.tm.is_running()
            && self.tm.height == height + 1
            && self.last_precommit != Some((self.tm.height, self.tm.round));
        if can_ride {
            self.ext_echo.insert(height, echo);
        } else {
            out.push(Out::Broadcast(NetMsg::Echo(echo)));
        }
    }

    /// Fix the `w` of an attempt once a quorum has echoed one digest and this validator holds a
    /// certificate it verified for that value.
    fn agree_on_w(&mut self, height: u64, pool: u64) {
        let quorum = self.setup.echo_quorum();
        let Some(hr) = self.heights.get_mut(&height) else {
            return;
        };
        let Some(at) = hr.attempts.get_mut(&pool) else {
            return;
        };
        if at.agreed_w.is_some() {
            return;
        }
        if !self.setup.mech.on(Mechanism::EchoQuorum) {
            // Without the rule: ζ under whatever certificate this validator verified first.
            at.agreed_w = at.w.clone();
            return;
        }
        let mut count: BTreeMap<Hash, usize> = BTreeMap::new();
        for e in at.echoes.values() {
            *count.entry(e.body.w_digest).or_default() += 1;
        }
        let Some((digest, _)) = count.into_iter().find(|(_, c)| *c >= quorum) else {
            return;
        };
        let own =
            at.w.as_ref()
                .filter(|w| release::w_digest(height, pool, &hr.id, w) == digest);
        at.agreed_w = own.cloned().or_else(|| at.other_w.get(&digest).cloned());
    }

    /// Advance the release of one attempt as far as the messages held allow. Nothing more is
    /// sent for a height whose key is on chain.
    fn progress(&mut self, height: u64, pool: u64, out: &mut Vec<Out>) {
        if self.is_done(height) {
            return;
        }
        let Some(hr) = self.heights.get(&height) else {
            return;
        };
        let Some(at) = hr.attempts.get(&pool) else {
            return;
        };
        let id = hr.id.clone();
        // W-certificate: 2f + 1 signed ω on one polynomial. Every ω of the attempt carries the
        // digest of the pool's one record.
        if at.w.is_none()
            && at.pres.len() >= self.setup.agree_min()
            && at.pres.len() != at.pres_tried
        {
            let msgs: Vec<Arc<Signed<PreMsg>>> = at.pres.values().cloned().collect();
            let reference = msgs[0].body.clone();
            let tried = msgs.len();
            self.decodings += 1;
            let res = release::certify(
                &self.setup,
                &self.shamir,
                &self.roster,
                &reference,
                &msgs,
                &self.decode_salt,
            );
            let at = self
                .heights
                .get_mut(&height)
                .unwrap()
                .attempts
                .get_mut(&pool)
                .unwrap();
            at.pres_tried = tried;
            if let Ok(c) = res {
                for bad in &c.off {
                    self.evidence.push(Evidence::Omega(OffPolynomial {
                        certificate: c.agree.clone(),
                        bad: bad.clone(),
                    }));
                }
                at.w = Some(Poly(c.value));
                at.wcert = Some(Arc::new(WCert {
                    height,
                    id: id.clone(),
                    pres: c.agree,
                }));
            }
        }
        // Echo the first certified value; ζ needs the decision certificate and a `w` that a
        // quorum echoed.
        self.send_echo(height, pool, out);
        self.agree_on_w(height, pool);
        let hr = self.heights.get(&height).unwrap();
        let at = &hr.attempts[&pool];
        if at.my_rel.is_none() && !at.rel_refused {
            if let (Some(dc), Some(w)) = (hr.dc.clone(), at.agreed_w.clone()) {
                match self.make_rel(height, pool, &id, dc.digest(), &w) {
                    Ok(rel) => {
                        self.trace.push(Trace::SentRel {
                            height,
                            pool,
                            id: id.clone(),
                        });
                        let at = self
                            .heights
                            .get_mut(&height)
                            .unwrap()
                            .attempts
                            .get_mut(&pool)
                            .unwrap();
                        at.rels.insert(self.index, rel.clone());
                        at.my_rel = Some(rel.clone());
                        // Pipelined: ζ rides on this validator's next precommit of height + 1,
                        // unless that precommit has already gone out (spec §6 (b)).
                        let can_ride = self.config.pipelined
                            && self.tm.is_running()
                            && self.tm.height == height + 1
                            && self.last_precommit != Some((self.tm.height, self.tm.round));
                        if can_ride {
                            self.ext_rel.insert(height, rel);
                        } else {
                            out.push(Out::Broadcast(NetMsg::Rel(rel)));
                        }
                    }
                    Err(reason) => {
                        self.heights
                            .get_mut(&height)
                            .unwrap()
                            .attempts
                            .get_mut(&pool)
                            .unwrap()
                            .rel_refused = true;
                        self.trace.push(Trace::PoolRefused { height, reason });
                    }
                }
            }
        }
        // Combine.
        let hr = self.heights.get(&height).unwrap();
        let at = &hr.attempts[&pool];
        if self.config.combine
            && hr.key.is_none()
            && at.rels.len() >= self.setup.agree_min()
            && at.rels.len() != at.rels_tried
        {
            if let (Some(w), Some(mpk)) = (at.agreed_w.clone(), self.mpk.clone()) {
                let msgs: Vec<Arc<Signed<RelMsg>>> = at.rels.values().cloned().collect();
                let tried = msgs.len();
                self.decodings += 1;
                let res = release::combine(
                    &self.setup,
                    &self.ring,
                    &self.shamir,
                    &self.roster,
                    &mpk,
                    height,
                    pool,
                    &id,
                    &w,
                    &msgs,
                    &self.decode_salt,
                );
                let hr = self.heights.get_mut(&height).unwrap();
                let at = hr.attempts.get_mut(&pool).unwrap();
                at.rels_tried = tried;
                let mut combined = false;
                match res {
                    Ok(c) => {
                        for bad in &c.off {
                            self.evidence.push(Evidence::Zeta(OffPolynomial {
                                certificate: c.certificate.clone(),
                                bad: bad.clone(),
                            }));
                        }
                        hr.key = Some(c.key);
                        at.rel_cert = c.certificate;
                        combined = true;
                    }
                    Err(CombineError::NotYetDecodable) | Err(CombineError::Key(_)) => {}
                }
                if combined {
                    self.key_obtained(height, out);
                }
            }
        }
    }

    /// Whether a release message for `height` whose attempt this validator does not know may
    /// wait in a buffer: the height is decided here and not done (the chain may assign the pool
    /// with a block this validator has not applied), or it is one of the next two heights.
    fn may_buffer(&self, height: u64) -> bool {
        match self.heights.get(&height) {
            Some(hr) if hr.dc.is_some() => !self.is_done(height),
            _ => height >= self.tm.height && height < self.tm.height + 2,
        }
    }

    fn knows_attempt(&self, height: u64, pool: u64) -> bool {
        self.heights
            .get(&height)
            .is_some_and(|hr| hr.attempts.contains_key(&pool))
    }

    fn on_pre(&mut self, m: Arc<Signed<PreMsg>>, out: &mut Vec<Out>) {
        let (height, pool) = (m.body.height, m.body.pool);
        if self.knows_attempt(height, pool) {
            self.answer_repeated_pre(&m, out);
            self.accept_pre(m);
            self.progress(height, pool, out);
        } else if self.may_buffer(height)
            && m.signer < self.setup.n
            && m.body.omega.0.len() == self.ring.d
            && (!self.setup.mech.on(Mechanism::VerifyBeforeBuffer) || m.verify(&self.roster))
        {
            // Verified before it takes its signer's slot: a message with a bad signature under
            // an honest index must not displace the real one.
            self.early_pres
                .entry(height)
                .or_default()
                .entry(m.signer)
                .or_insert(m);
        }
    }

    /// consistency-liveness.md Rule 8, second half. An ω this validator already holds from the
    /// same signer is a retransmission: the signer has no key for the height. Answer with the
    /// key if this validator has one, else with the W-certificate; once per signer between two
    /// ticks, so that repeating a message draws one answer.
    fn answer_repeated_pre(&mut self, m: &Signed<PreMsg>, out: &mut Vec<Out>) {
        if !self.setup.mech.on(Mechanism::Retransmit) || m.signer == self.index {
            return;
        }
        let Some(hr) = self.heights.get_mut(&m.body.height) else {
            return;
        };
        let Some(at) = hr.attempts.get_mut(&m.body.pool) else {
            return;
        };
        if at.replied.contains(&m.signer)
            || !at
                .pres
                .get(&m.signer)
                .is_some_and(|have| have.body == m.body)
        {
            return;
        }
        let msg = if let Some(key) = &hr.key {
            NetMsg::Key(Arc::new(PostedKey {
                height: m.body.height,
                id: hr.id.clone(),
                bytes: key.to_posted_bytes(&self.ring),
            }))
        } else if let Some(wc) = &at.wcert {
            NetMsg::WCert(wc.clone())
        } else {
            return;
        };
        at.replied.push(m.signer);
        out.push(Out::Send { to: m.signer, msg });
    }

    /// Called every ρ by the driver.
    ///
    /// consistency-liveness.md Rule 8, first half: for every decided height that is not done
    /// and that this validator holds no key for, its ω, its echo and its ζ of every attempt go
    /// out again. A message of a first transmission can be lost for good (a receiver that had
    /// not decided the height and was more than one height behind drops it); a repeated one
    /// cannot. The same holds for this validator's transactions that no block has included and
    /// for its requests for a late envelope (Rule 7). A validator that holds a key for a height
    /// that is not done submits `Done` when its turn has come ([`Self::key_obtained`]).
    pub fn on_tick(&mut self) -> Vec<Out> {
        let mut out = Vec::new();
        let mut submit = Vec::new();
        for (&height, hr) in self.heights.iter_mut() {
            if hr.key.is_some() && !hr.done_sent {
                hr.done_wait = hr.done_wait.saturating_sub(1);
                if hr.done_wait == 0 {
                    submit.push(height);
                }
            }
        }
        for height in submit {
            self.submit_done(height, &mut out);
        }
        if !self.setup.mech.on(Mechanism::Retransmit) {
            return out;
        }
        let chain = self.chain.as_ref();
        for (height, hr) in self.heights.iter_mut() {
            let done = chain.is_some_and(|c| c.is_done(*height));
            for at in hr.attempts.values_mut() {
                at.replied.clear();
                if hr.dc.is_none() || hr.key.is_some() || done {
                    continue;
                }
                out.extend(at.my_pre.clone().map(|m| Out::Broadcast(NetMsg::Pre(m))));
                out.extend(at.my_echo.clone().map(|m| Out::Broadcast(NetMsg::Echo(m))));
                out.extend(at.my_rel.clone().map(|m| Out::Broadcast(NetMsg::Rel(m))));
            }
        }
        out.extend(
            self.my_txs
                .iter()
                .map(|tx| Out::Broadcast(NetMsg::Tx(tx.clone()))),
        );
        let partial: Vec<u64> = self.partial.keys().copied().collect();
        for pool in partial {
            self.request_envelopes(pool, &mut out);
        }
        out
    }

    fn on_rel(&mut self, m: Arc<Signed<RelMsg>>, out: &mut Vec<Out>) {
        let (height, pool) = (m.body.height, m.body.pool);
        if self.knows_attempt(height, pool) {
            self.accept_rel(m);
            self.progress(height, pool, out);
        } else if self.may_buffer(height)
            && m.signer < self.setup.n
            && m.body.z1.0.len() == self.ring.d
            && m.body.z3.0.len() == self.ring.d
            && (!self.setup.mech.on(Mechanism::VerifyBeforeBuffer) || m.verify(&self.roster))
        {
            self.early_rels
                .entry(height)
                .or_default()
                .entry(m.signer)
                .or_insert(m);
        }
    }

    fn on_echo(&mut self, m: Arc<Signed<EchoMsg>>, out: &mut Vec<Out>) {
        let (height, pool) = (m.body.height, m.body.pool);
        if self.knows_attempt(height, pool) {
            self.accept_echo(m);
            self.progress(height, pool, out);
        } else if self.may_buffer(height) && m.signer < self.setup.n && m.verify(&self.roster) {
            self.early_echoes
                .entry(height)
                .or_default()
                .entry(m.signer)
                .or_insert(m);
        }
    }

    /// A W-certificate from someone else. Adopted only if it verifies. The first value this
    /// validator certifies is the one it echoes; a certificate for another value is kept only
    /// so that ζ can be computed if the quorum echoes that one.
    fn on_wcert(&mut self, wc: Arc<WCert>, out: &mut Vec<Out>) {
        let Some(pool) = wc.pool() else {
            return;
        };
        let Some(hr) = self.heights.get(&wc.height) else {
            return;
        };
        let Some(at) = hr.attempts.get(&pool) else {
            return;
        };
        if at.agreed_w.is_some() || hr.id != wc.id {
            return;
        }
        let known_rec = self.pool_records.get(&pool).map(|r| r.digest(&self.setup));
        if wc.pres.first().map(|m| m.body.pool_rec) != known_rec {
            return;
        }
        if hr.wcert_decodings >= MAX_WCERT_DECODINGS {
            return;
        }
        self.heights.get_mut(&wc.height).unwrap().wcert_decodings += 1;
        let w = if self.setup.mech.on(Mechanism::VerifyWCert) {
            self.decodings += 1;
            wc.verify(&self.setup, &self.shamir, &self.roster, &self.decode_salt)
        } else {
            // v1: take w from whatever the certificate carries.
            let k = self.setup.degree() + 1;
            let parties: Vec<usize> = wc.pres.iter().take(k).map(|m| m.signer).collect();
            let rows: Vec<&[u64]> = wc
                .pres
                .iter()
                .take(k)
                .map(|m| m.body.omega.0.as_slice())
                .collect();
            self.shamir.interpolate_at_zero(&parties, &rows).map(Poly)
        };
        if let Some(w) = w {
            let hr = self.heights.get_mut(&wc.height).unwrap();
            let digest = release::w_digest(wc.height, pool, &hr.id, &w);
            let at = hr.attempts.get_mut(&pool).unwrap();
            if at.w.is_none() {
                at.w = Some(w);
                at.wcert = Some(wc.clone());
            } else if at.other_w.len() < 4 {
                at.other_w.insert(digest, w);
            }
            self.progress(wc.height, pool, out);
        }
    }

    /// A key someone posted to this validator. Accepted on `KeyValid` as this validator's key
    /// for the height until the chain records one.
    fn on_key(&mut self, k: &PostedKey, out: &mut Vec<Out>) {
        let Some(mpk) = self.mpk.clone() else {
            return;
        };
        let Some(hr) = self.heights.get_mut(&k.height) else {
            return;
        };
        if hr.key.is_some() || hr.dc.is_none() || hr.id != k.id {
            return;
        }
        if let Some(key) = k.verify(&self.setup, &self.ring, &mpk) {
            hr.key = Some(key);
            self.key_obtained(k.height, out);
        }
    }

    // ---------------------------------------------------------------- consensus glue

    fn extension_valid(&self, ext: &Extension) -> bool {
        match ext {
            Extension::Pre(m) => m.verify(&self.roster),
            Extension::Rel(m) => m.verify(&self.roster),
            Extension::Echo(m) => m.verify(&self.roster),
            Extension::Opaque(_) => false,
        }
    }

    fn absorb(&mut self, tm_out: Vec<TmOut>, out: &mut Vec<Out>) {
        for o in tm_out {
            match o {
                TmOut::Proposal(p) => out.push(Out::Broadcast(NetMsg::Proposal(p))),
                TmOut::Schedule(t) => out.push(Out::Timer(t)),
                TmOut::Vote(v) => {
                    let h = v.body.height;
                    if v.body.kind == VoteKind::Precommit {
                        self.last_precommit = Some((h, v.body.round));
                    }
                    let mut ext = None;
                    if self.config.pipelined && h > 0 {
                        ext = match v.body.kind {
                            VoteKind::Prevote => self.ext_pre.remove(&(h - 1)).map(Extension::Pre),
                            VoteKind::Precommit => {
                                // One extension per vote: ζ if it is ready, and then a waiting
                                // echo goes out on its own.
                                let echo = self.ext_echo.remove(&(h - 1));
                                match (self.ext_rel.remove(&(h - 1)), echo) {
                                    (Some(rel), echo) => {
                                        out.extend(echo.map(|e| Out::Broadcast(NetMsg::Echo(e))));
                                        Some(Extension::Rel(rel))
                                    }
                                    (None, echo) => echo.map(Extension::Echo),
                                }
                            }
                        };
                    }
                    if !self.setup.mech.on(Mechanism::PreAfterDecision)
                        && v.body.kind == VoteKind::Precommit
                    {
                        // v1 timing: ω for the block rides on this height's own precommit.
                        let block = v
                            .body
                            .block_id
                            .and_then(|id| self.tm.proposal_block(h, &id));
                        if let (Some(block), Some(pool)) = (block, self.expected_pool(h)) {
                            let id = self.identity_of(h, &block);
                            if let Ok(pre) = self.make_pre(h, pool, &id, [0u8; 32]) {
                                self.trace.push(Trace::SentPre {
                                    height: h,
                                    pool,
                                    id,
                                });
                                ext = Some(Extension::Pre(pre));
                            }
                        }
                    }
                    out.push(Out::Broadcast(NetMsg::Vote(VoteMsg { vote: v, ext })));
                }
                TmOut::RoundTimedOut { height, .. } => {
                    if !self.setup.mech.on(Mechanism::KeepPoolOnTimeout) {
                        // v1: erase the pool when the view times out.
                        if let Some(pool) = self.expected_pool(height) {
                            self.pools.remove(&pool);
                        }
                    }
                }
                TmOut::Decided(dc) => self.on_decided(dc, out),
            }
        }
    }

    /// Start consensus at `height` and run until `last_height` is decided. The chain state must
    /// exist ([`Self::chain_genesis`]): its first block is the first height run here.
    pub fn start_consensus(&mut self, height: u64, last_height: u64) -> Vec<Out> {
        let mut out = Vec::new();
        assert!(self.chain.is_some(), "chain_genesis before consensus");
        let running = self.tm.is_running();
        self.tm.last_height = last_height;
        if self.tm.decisions.contains_key(&height) || (running && self.tm.height >= height) {
            // Already at or past this height: a decided height is never run again.
            return out;
        }
        let tm_out = self.tm.start(&self.keys.sig_sk, height);
        self.absorb(tm_out, &mut out);
        out
    }

    pub fn on_timeout(&mut self, t: Timeout) -> Vec<Out> {
        let mut out = Vec::new();
        let tm_out = self.tm.on_timeout(&self.keys.sig_sk, t);
        self.absorb(tm_out, &mut out);
        out
    }

    /// Process one message delivered from validator `from`. The sender matters only for a
    /// request to send an envelope again, which is answered to it; everything else is checked
    /// by its signatures or its commitment.
    pub fn handle(&mut self, from: usize, msg: &NetMsg) -> Vec<Out> {
        let mut out = Vec::new();
        match msg {
            NetMsg::Proposal(p) => {
                if p.verify(&self.roster) {
                    let tm_out = self.tm.on_proposal(&self.keys.sig_sk, p.clone());
                    self.absorb(tm_out, &mut out);
                }
            }
            NetMsg::Vote(vm) => {
                if !vm.vote.verify(&self.roster) {
                    return out;
                }
                if !self.setup.mech.on(Mechanism::VoteIgnoresExtension) {
                    if let Some(ext) = &vm.ext {
                        if !self.extension_valid(ext) {
                            return out;
                        }
                    }
                }
                // The extension is handled on its own, as the standalone message would be, and
                // ignored if it is not one. It is handled first so that a ζ it makes possible
                // can ride on the precommit this vote may trigger.
                match &vm.ext {
                    Some(Extension::Pre(m)) => self.on_pre(m.clone(), &mut out),
                    Some(Extension::Rel(m)) => self.on_rel(m.clone(), &mut out),
                    Some(Extension::Echo(m)) => self.on_echo(m.clone(), &mut out),
                    Some(Extension::Opaque(_)) | None => {}
                }
                // The vote counts whatever its extension is.
                let tm_out = self.tm.on_vote(&self.keys.sig_sk, vm.vote.clone());
                self.absorb(tm_out, &mut out);
            }
            NetMsg::Decision(dc) => {
                let verified = !self.setup.mech.on(Mechanism::VerifyDecisionCert)
                    || dc.verify(&self.setup, &self.roster);
                if verified {
                    let tm_out = self.tm.on_decision_cert(&self.keys.sig_sk, dc.clone());
                    self.absorb(tm_out, &mut out);
                }
            }
            NetMsg::Pre(m) => self.on_pre(m.clone(), &mut out),
            NetMsg::Rel(m) => self.on_rel(m.clone(), &mut out),
            NetMsg::WCert(wc) => self.on_wcert(wc.clone(), &mut out),
            NetMsg::Echo(m) => self.on_echo(m.clone(), &mut out),
            NetMsg::Key(k) => self.on_key(k, &mut out),
            NetMsg::Tx(tx) => self.on_tx(tx),
            NetMsg::Envelope(env) => self.on_envelope(env, &mut out),
            NetMsg::Resend { pool } => self.on_resend(from, *pool, &mut out),
        }
        out
    }
}
