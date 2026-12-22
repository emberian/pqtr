//! One validator: its keys, its shares, its consensus state and its release state.
//!
//! A [`Validator`] sees only what is delivered to it. Dealing sessions (DKG, Prep) are driven
//! round by round over a broadcast channel; consensus and the post-decision messages are driven
//! by [`Validator::handle`] and [`Validator::on_timeout`] under any delivery order.
//!
//! The release rules (spec §6-§8):
//! - ω for height `h` is sent only after this validator has decided `h` with a certificate it
//!   verified; ζ only after it also holds a W-certificate. Nothing else triggers either.
//! - One pool per height, bound to the first identity it is used for, kept until ζ is sent.
//!   No timeout erases a pool.
//! - A vote counts on its own signature. Its extension is processed separately and ignored if
//!   it is not a valid ω or ζ message.

use crate::consensus::{Block, DecisionCert, Proposal, Tendermint, Timeout, TmOut, Vote, VoteKind};
use crate::dealing::{
    self, Answer, Complaint, DealHeader, DealerVerdict, DealingEvidence, DealingSpec, DealingState,
    Dealt, Envelope,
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
use std::collections::BTreeMap;
use std::sync::Arc;
use zeroize::Zeroize;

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
}

impl Evidence {
    pub fn culprit(&self) -> usize {
        match self {
            Self::Dealing(_, e) => e.culprit(),
            Self::Vk(e) => e.culprit(),
            Self::Omega(e) => e.culprit(),
            Self::Zeta(e) => e.culprit(),
            Self::Echo(a, _) => a.signer,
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
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Config {
    /// Carry ω and ζ of height `h` on the votes of `h + 1` (spec §6 option (b)).
    pub pipelined: bool,
    /// Combine keys locally from RelMsgs.
    pub combine: bool,
    /// Identities are a function of the height alone; ω is exchanged when the pool is dealt
    /// and ζ is the only message after the decision (IMPLEMENTATION_NOTES §slot-bound).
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
        id: Vec<u8>,
    },
    SentRel {
        height: u64,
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
}

/// Why a finished Prep session gave this validator no pool.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PrepError {
    /// Fewer than `f + 1` dealers qualified: no honest dealer is guaranteed. The pool does not
    /// exist for anyone.
    TooFewQualifiedDealers { have: usize, need: usize },
    /// The pool exists, but this validator holds no share from one of its qualified dealers.
    MissingShare,
    /// A pool with this index already exists here; it is never replaced.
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

/// Release state of one height.
#[derive(Default)]
pub struct HeightRelease {
    pub dc: Option<Arc<DecisionCert>>,
    pub id: Vec<u8>,
    pub pres: BTreeMap<usize, Arc<Signed<PreMsg>>>,
    pub rels: BTreeMap<usize, Arc<Signed<RelMsg>>>,
    /// The value of the first W-certificate this validator verified, and that certificate.
    /// This is the value it echoes.
    pub w: Option<Poly>,
    pub wcert: Option<Arc<WCert>>,
    /// Signed echoes of a `w` digest for this height's pool, one per signer.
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
    pub key: Option<IdentityKey>,
    /// The ζ messages the key was decoded from.
    pub rel_cert: Vec<Arc<Signed<RelMsg>>>,
    pres_tried: usize,
    rels_tried: usize,
    /// The pool refused ζ for this height; do not ask again.
    rel_refused: bool,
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
    pools: BTreeMap<u64, PoolState>,
    /// The on-chain record of every Prep session this validator has seen close with a pool.
    pool_records: BTreeMap<u64, PoolRecord>,
    /// ζ sent under the current master key.
    releases: u64,
    /// The `w` digest this validator echoed for each pool: one echo per pool, ever.
    echoed: BTreeMap<u64, Hash>,
    pub tm: Tendermint,
    pub heights: BTreeMap<u64, HeightRelease>,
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
            pools: BTreeMap::new(),
            pool_records: BTreeMap::new(),
            releases: 0,
            echoed: BTreeMap::new(),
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

    /// The recorded qualified set of `pool`, once its Prep session has closed with a pool.
    pub fn pool_record(&self, pool: u64) -> Option<&PoolRecord> {
        self.pool_records.get(&pool)
    }

    /// ζ sent under the current master key.
    pub fn releases(&self) -> u64 {
        self.releases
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

    /// End of Prep for `pool`, after every dealer of its session is settled from the session's
    /// transcript.
    ///
    /// The pool exists only if at least `f + 1` dealers qualified. With at most `f` corrupt
    /// validators one of them is honest, whatever the timing of the session was: this is where
    /// "every pool has an honest dealer" comes from (spec §5). A validator that holds a share of
    /// every qualified dealer installs the pool. If the height of the pool was decided while
    /// the pool was missing, ω is sent now.
    pub fn prep_finish(&mut self, pool: u64) -> Vec<Out> {
        let mut out = Vec::new();
        let spec = DealingSpec::prep(&self.setup, pool);
        let Some(run) = self.sessions.remove(&spec.session) else {
            return out;
        };
        let qualified = run.state.all_qualified();
        let need = self.setup.prep_min_qualified();
        let refusal = if self.pools.contains_key(&pool) || self.pool_records.contains_key(&pool) {
            Some(PrepError::AlreadyDealt)
        } else if qualified.len() < need {
            Some(PrepError::TooFewQualifiedDealers {
                have: qualified.len(),
                need,
            })
        } else {
            None
        };
        if let Some(reason) = refusal {
            self.trace.push(Trace::PrepUnusable { pool, reason });
            return out;
        }
        let record = PoolRecord { pool, qualified };
        let rec_digest = record.digest(&self.setup);
        self.pool_records.insert(pool, record);
        // ω received before this validator knew the record: keep those made under it.
        for hr in self.heights.values_mut() {
            hr.pres
                .retain(|_, m| m.body.pool != pool || m.body.pool_rec == rec_digest);
        }
        if !run.state.without_share.is_empty() {
            self.trace.push(Trace::PrepUnusable {
                pool,
                reason: PrepError::MissingShare,
            });
            return out;
        }
        let d = self.ring.d;
        let agg = run.state.into_aggregate();
        let share = PoolShare {
            p0: Poly(agg[0][..d].to_vec()),
            p1: Poly(agg[0][d..].to_vec()),
            p3: Poly(agg[1].clone()),
        };
        self.pools.insert(pool, PoolState::Unused(share));
        if self.setup.mech.on(Mechanism::LateOmega) && !self.config.slot_bound {
            // Heights that use this pool and were decided before it arrived.
            let waiting: Vec<u64> = self
                .heights
                .iter()
                .filter(|(h, hr)| {
                    self.setup.pool_of_height(**h) == pool && hr.dc.is_some() && hr.my_pre.is_none()
                })
                .map(|(h, _)| *h)
                .collect();
            for height in waiting {
                self.heights.get_mut(&height).unwrap().rel_refused = false;
                self.send_pre(height, false, &mut out);
                self.progress(height, &mut out);
            }
        }
        out
    }

    // ---------------------------------------------------------------- release

    fn identity_of(&self, height: u64, block: &Block) -> Vec<u8> {
        if self.config.slot_bound {
            release::slot_identity(&self.setup, height)
        } else {
            release::identity(&self.setup, height, &block.outcome())
        }
    }

    /// Spec §7 steps 2-5: bind the pool of `height` to `id` and compute ω.
    pub(crate) fn make_pre(
        &mut self,
        height: u64,
        id: &[u8],
        dc_digest: Hash,
    ) -> Result<Arc<Signed<PreMsg>>, PoolError> {
        let pool = self.setup.pool_of_height(height);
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

    /// Spec §8: with `w_h` certified, compute ζ and erase the pool share.
    fn make_rel(
        &mut self,
        height: u64,
        id: &[u8],
        dc_digest: Hash,
        w: &Poly,
    ) -> Result<Arc<Signed<RelMsg>>, PoolError> {
        let pool = self.setup.pool_of_height(height);
        if !self.setup.pool_within_budget(pool) {
            return Err(PoolError::BudgetExhausted);
        }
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

    /// Slot-bound mode: the identity of the pool of `height` is public once the pool exists, so
    /// ω can be sent now.
    pub fn slot_pre(&mut self, height: u64) -> Vec<Out> {
        assert!(self.config.slot_bound);
        let mut out = Vec::new();
        let id = release::slot_identity(&self.setup, height);
        let hr = self.heights.entry(height).or_default();
        hr.id = id.clone();
        match self.make_pre(height, &id, [0u8; 32]) {
            Ok(pre) => {
                self.trace.push(Trace::SentPre { height, id });
                let hr = self.heights.get_mut(&height).unwrap();
                hr.pres.insert(self.index, pre.clone());
                hr.my_pre = Some(pre.clone());
                out.push(Out::Broadcast(NetMsg::Pre(pre)));
            }
            Err(reason) => self.trace.push(Trace::PoolRefused { height, reason }),
        }
        self.progress(height, &mut out);
        out
    }

    /// Spec §7: send ω for a height this validator has decided. Called at the decision, and
    /// again when the height's pool arrives after the decision. `may_ride` lets the message
    /// travel on the next height's prevote in the pipelined mode.
    fn send_pre(&mut self, height: u64, may_ride: bool, out: &mut Vec<Out>) {
        let Some(hr) = self.heights.get(&height) else {
            return;
        };
        let Some(dc) = hr.dc.clone() else {
            return;
        };
        if hr.my_pre.is_some() {
            return;
        }
        let id = hr.id.clone();
        match self.make_pre(height, &id, dc.digest()) {
            Ok(pre) => {
                self.trace.push(Trace::SentPre {
                    height,
                    id: id.clone(),
                });
                let hr = self.heights.get_mut(&height).unwrap();
                hr.pres.insert(self.index, pre.clone());
                hr.my_pre = Some(pre.clone());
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
        hr.id = id.clone();
        hr.dc = Some(dc.clone());
        if !self.config.slot_bound && hr.my_pre.is_none() {
            self.send_pre(height, true, out);
        }
        // Messages that arrived before this validator decided.
        if let Some(buf) = self.early_pres.remove(&height) {
            for (_, m) in buf {
                self.accept_pre(m);
            }
        }
        if let Some(buf) = self.early_rels.remove(&height) {
            for (_, m) in buf {
                self.accept_rel(m);
            }
        }
        if let Some(buf) = self.early_echoes.remove(&height) {
            for (_, m) in buf {
                self.accept_echo(m);
            }
        }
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
        self.progress(height, out);
    }

    /// Store a PreMsg for a height whose identity this validator knows.
    fn accept_pre(&mut self, m: Arc<Signed<PreMsg>>) {
        let height = m.body.height;
        let pool = self.setup.pool_of_height(height);
        let d = self.ring.d;
        let known_rec = self.pool_records.get(&pool).map(|r| r.digest(&self.setup));
        let Some(hr) = self.heights.get_mut(&height) else {
            return;
        };
        if m.signer >= self.setup.n
            || hr.pres.contains_key(&m.signer)
            || m.body.id != hr.id
            || m.body.pool != pool
            || known_rec.is_some_and(|r| r != m.body.pool_rec)
            || m.body.omega.0.len() != d
            || !m.verify(&self.roster)
        {
            return;
        }
        hr.pres.insert(m.signer, m.clone());
        // A value that arrives after w is certified is still checked against the polynomial.
        if let Some(wc) = hr.wcert.clone() {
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
        let height = m.body.height;
        let d = self.ring.d;
        let Some(hr) = self.heights.get_mut(&height) else {
            return;
        };
        if m.signer >= self.setup.n
            || hr.rels.contains_key(&m.signer)
            || m.body.id != hr.id
            || m.body.pool != self.setup.pool_of_height(height)
            || m.body.z1.0.len() != d
            || m.body.z3.0.len() != d
            || !m.verify(&self.roster)
        {
            return;
        }
        hr.rels.insert(m.signer, m.clone());
        if hr.key.is_some() && !hr.rel_cert.is_empty() {
            let cert = hr.rel_cert.clone();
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

    /// Store a signed echo for a height whose identity this validator knows.
    fn accept_echo(&mut self, m: Arc<Signed<EchoMsg>>) {
        let height = m.body.height;
        let pool = self.setup.pool_of_height(height);
        let Some(hr) = self.heights.get_mut(&height) else {
            return;
        };
        if m.signer >= self.setup.n || m.body.id != hr.id || m.body.pool != pool {
            return;
        }
        if let Some(first) = hr.echoes.get(&m.signer) {
            // A second echo of one signer for the pool counts for nothing. If it differs from
            // the first, the two signatures convict the signer.
            if first.body != m.body
                && !hr.echo_convicted.contains(&m.signer)
                && m.verify(&self.roster)
            {
                hr.echo_convicted.push(m.signer);
                self.evidence.push(Evidence::Echo(first.clone(), m));
            }
            return;
        }
        if !m.verify(&self.roster) {
            return;
        }
        hr.echoes.insert(m.signer, m);
    }

    /// Echo the digest of the first `w` this validator certified for the pool of `height`.
    /// One echo per pool: a second certificate, for whatever value, draws none. The digest is
    /// recorded in `echoed` before the signature is made; a deployment writes that record to
    /// stable storage first, so that a restart cannot produce a second echo for the pool.
    fn send_echo(&mut self, height: u64, out: &mut Vec<Out>) {
        let pool = self.setup.pool_of_height(height);
        let Some(hr) = self.heights.get(&height) else {
            return;
        };
        let Some(w) = hr.w.as_ref() else {
            return;
        };
        if self.echoed.contains_key(&pool) {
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
        let hr = self.heights.get_mut(&height).unwrap();
        hr.echoes.insert(self.index, echo.clone());
        hr.my_echo = Some(echo.clone());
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

    /// Fix the `w` of `height` once a quorum has echoed one digest and this validator holds a
    /// certificate it verified for that value.
    fn agree_on_w(&mut self, height: u64) {
        let pool = self.setup.pool_of_height(height);
        let quorum = self.setup.echo_quorum();
        let Some(hr) = self.heights.get_mut(&height) else {
            return;
        };
        if hr.agreed_w.is_some() {
            return;
        }
        if !self.setup.mech.on(Mechanism::EchoQuorum) {
            // Without the rule: ζ under whatever certificate this validator verified first.
            hr.agreed_w = hr.w.clone();
            return;
        }
        let mut count: BTreeMap<Hash, usize> = BTreeMap::new();
        for e in hr.echoes.values() {
            *count.entry(e.body.w_digest).or_default() += 1;
        }
        let Some((digest, _)) = count.into_iter().find(|(_, c)| *c >= quorum) else {
            return;
        };
        let own =
            hr.w.as_ref()
                .filter(|w| release::w_digest(height, pool, &hr.id, w) == digest);
        hr.agreed_w = own.cloned().or_else(|| hr.other_w.get(&digest).cloned());
    }

    /// Advance the release of `height` as far as the messages held allow.
    fn progress(&mut self, height: u64, out: &mut Vec<Out>) {
        let Some(hr) = self.heights.get(&height) else {
            return;
        };
        let id = hr.id.clone();
        let pool = self.setup.pool_of_height(height);
        // W-certificate: 2f + 1 signed ω on one polynomial.
        if hr.w.is_none()
            && hr.pres.len() >= self.setup.agree_min()
            && hr.pres.len() != hr.pres_tried
        {
            let msgs: Vec<Arc<Signed<PreMsg>>> = hr.pres.values().cloned().collect();
            // All ω here carry this validator's pool record if it knows one. If it does not,
            // decode among the messages that share the most common record.
            let mut by_rec: BTreeMap<Hash, usize> = BTreeMap::new();
            for m in &msgs {
                *by_rec.entry(m.body.pool_rec).or_default() += 1;
            }
            let common = by_rec
                .iter()
                .max_by_key(|(_, c)| **c)
                .map(|(r, _)| *r)
                .unwrap();
            let reference = msgs
                .iter()
                .find(|m| m.body.pool_rec == common)
                .unwrap()
                .body
                .clone();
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
            let hr = self.heights.get_mut(&height).unwrap();
            hr.pres_tried = tried;
            if let Ok(c) = res {
                for bad in &c.off {
                    self.evidence.push(Evidence::Omega(OffPolynomial {
                        certificate: c.agree.clone(),
                        bad: bad.clone(),
                    }));
                }
                hr.w = Some(Poly(c.value));
                hr.wcert = Some(Arc::new(WCert {
                    height,
                    id: id.clone(),
                    pres: c.agree,
                }));
            }
        }
        // Echo the first certified value; ζ needs the decision certificate and a `w` that a
        // quorum echoed.
        self.send_echo(height, out);
        self.agree_on_w(height);
        let hr = self.heights.get(&height).unwrap();
        if hr.my_rel.is_none() && !hr.rel_refused {
            if let (Some(dc), Some(w)) = (hr.dc.clone(), hr.agreed_w.clone()) {
                match self.make_rel(height, &id, dc.digest(), &w) {
                    Ok(rel) => {
                        self.trace.push(Trace::SentRel {
                            height,
                            id: id.clone(),
                        });
                        let hr = self.heights.get_mut(&height).unwrap();
                        hr.rels.insert(self.index, rel.clone());
                        hr.my_rel = Some(rel.clone());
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
                        self.heights.get_mut(&height).unwrap().rel_refused = true;
                        self.trace.push(Trace::PoolRefused { height, reason });
                    }
                }
            }
        }
        // Combine.
        let hr = self.heights.get(&height).unwrap();
        if self.config.combine
            && hr.key.is_none()
            && hr.rels.len() >= self.setup.agree_min()
            && hr.rels.len() != hr.rels_tried
        {
            if let (Some(w), Some(mpk)) = (hr.agreed_w.clone(), self.mpk.clone()) {
                let msgs: Vec<Arc<Signed<RelMsg>>> = hr.rels.values().cloned().collect();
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
                hr.rels_tried = tried;
                match res {
                    Ok(c) => {
                        for bad in &c.off {
                            self.evidence.push(Evidence::Zeta(OffPolynomial {
                                certificate: c.certificate.clone(),
                                bad: bad.clone(),
                            }));
                        }
                        hr.key = Some(c.key);
                        hr.rel_cert = c.certificate;
                    }
                    Err(CombineError::NotYetDecodable) | Err(CombineError::Key(_)) => {}
                }
            }
        }
    }

    fn on_pre(&mut self, m: Arc<Signed<PreMsg>>, out: &mut Vec<Out>) {
        let height = m.body.height;
        if self.config.slot_bound
            && !self.heights.contains_key(&height)
            && self.pools.contains_key(&self.setup.pool_of_height(height))
        {
            // The identity of a slot-bound pool is known before the decision.
            self.heights.entry(height).or_default().id =
                release::slot_identity(&self.setup, height);
        }
        if self.heights.contains_key(&height) {
            self.answer_repeated_pre(&m, out);
            self.accept_pre(m);
            self.progress(height, out);
        } else if height >= self.tm.height
            && height < self.tm.height + 2
            && m.signer < self.setup.n
            && m.body.pool == self.setup.pool_of_height(height)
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
        if hr.replied.contains(&m.signer)
            || !hr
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
        } else if let Some(wc) = &hr.wcert {
            NetMsg::WCert(wc.clone())
        } else {
            return;
        };
        hr.replied.push(m.signer);
        out.push(Out::Send { to: m.signer, msg });
    }

    /// consistency-liveness.md Rule 8, first half: called every ρ by the driver. For every
    /// decided height this validator holds no key for, its ω, its echo and its ζ go out again.
    /// A message of a first transmission can be lost for good (a receiver that had not decided
    /// the height and was more than one height behind drops it); a repeated one cannot.
    pub fn on_tick(&mut self) -> Vec<Out> {
        let mut out = Vec::new();
        if !self.setup.mech.on(Mechanism::Retransmit) {
            return out;
        }
        for hr in self.heights.values_mut() {
            hr.replied.clear();
            if hr.dc.is_none() || hr.key.is_some() {
                continue;
            }
            out.extend(hr.my_pre.clone().map(|m| Out::Broadcast(NetMsg::Pre(m))));
            out.extend(hr.my_echo.clone().map(|m| Out::Broadcast(NetMsg::Echo(m))));
            out.extend(hr.my_rel.clone().map(|m| Out::Broadcast(NetMsg::Rel(m))));
        }
        out
    }

    fn on_rel(&mut self, m: Arc<Signed<RelMsg>>, out: &mut Vec<Out>) {
        let height = m.body.height;
        if self.heights.contains_key(&height) {
            self.accept_rel(m);
            self.progress(height, out);
        } else if height >= self.tm.height
            && height < self.tm.height + 2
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
        let height = m.body.height;
        if self.heights.contains_key(&height) {
            self.accept_echo(m);
            self.progress(height, out);
        } else if height >= self.tm.height
            && height < self.tm.height + 2
            && m.signer < self.setup.n
            && m.body.pool == self.setup.pool_of_height(height)
            && m.verify(&self.roster)
        {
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
        let Some(hr) = self.heights.get(&wc.height) else {
            return;
        };
        if hr.agreed_w.is_some() || hr.id != wc.id {
            return;
        }
        let known_rec = self
            .pool_records
            .get(&self.setup.pool_of_height(wc.height))
            .map(|r| r.digest(&self.setup));
        if let (Some(rec), Some(first)) = (known_rec, wc.pres.first()) {
            if first.body.pool_rec != rec {
                return;
            }
        }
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
            let pool = self.setup.pool_of_height(wc.height);
            let hr = self.heights.get_mut(&wc.height).unwrap();
            if hr.w.is_none() {
                hr.w = Some(w);
                hr.wcert = Some(wc.clone());
            } else if hr.other_w.len() < 4 {
                hr.other_w
                    .insert(release::w_digest(wc.height, pool, &hr.id, &w), w);
            }
            self.progress(wc.height, out);
        }
    }

    fn on_key(&mut self, k: &PostedKey) {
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
                        if let Some(block) = v
                            .body
                            .block_id
                            .and_then(|id| self.tm.proposal_block(h, &id))
                        {
                            let id = self.identity_of(h, &block);
                            if let Ok(pre) = self.make_pre(h, &id, [0u8; 32]) {
                                self.trace.push(Trace::SentPre { height: h, id });
                                ext = Some(Extension::Pre(pre));
                            }
                        }
                    }
                    out.push(Out::Broadcast(NetMsg::Vote(VoteMsg { vote: v, ext })));
                }
                TmOut::RoundTimedOut { height, .. } => {
                    if !self.setup.mech.on(Mechanism::KeepPoolOnTimeout) {
                        // v1: erase the pool when the view times out.
                        self.pools.remove(&self.setup.pool_of_height(height));
                    }
                }
                TmOut::Decided(dc) => self.on_decided(dc, out),
            }
        }
    }

    /// Start consensus at `height` and run until `last_height` is decided.
    pub fn start_consensus(&mut self, height: u64, last_height: u64) -> Vec<Out> {
        let mut out = Vec::new();
        self.tm.last_height = last_height;
        if self.tm.decisions.contains_key(&height)
            || (self.tm.is_running() && self.tm.height >= height)
        {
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

    /// Process one delivered message.
    pub fn handle(&mut self, msg: &NetMsg) -> Vec<Out> {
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
            NetMsg::Key(k) => self.on_key(k),
        }
        out
    }
}
