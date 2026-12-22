//! Dealer-free threshold ML-KEM-768 key generation with identifiable abort, key pools, proactive
//! refresh, cross-committee resharing, and certificate-gated BFT release.
//!
//! Two key-generation protocols run on one engine ([`protocol`]):
//! - **Unpacked** ([`Params::new`]): Shamir sharing of degree `f = floor((n - 1) / 3)`, one value
//!   per sharing. Square shares are masked by pairwise mask streams, the square check opens a
//!   degree-`2f` combination, and `t̂` is posted by everyone and Reed–Solomon decoded.
//! - **Packed** ([`Params::packed`], [`packed`]): one sharing holds one value of `ell` keys, and a
//!   stored block holds `ell_s` coefficients of one key. Design and measurements:
//!   `docs/reports/pqtr-mpc-pk.md`.
//!
//! The unpacked protocol is not the width-1 case of the packed one and is kept as it is: at width 1
//! a degree-`2f` opening is fixed by the honest shares, so its square check, its pairwise masks and
//! its decoded opening are each cheaper than what packing needs in their place.
//!
//! Common to both:
//! - Every party is a [`protocol::Party`] holding only its own state; the adversary replaces
//!   corrupt parties' traffic arbitrarily ([`protocol::Adversary`]); blame is computed only from
//!   chain posts and from messages that open under a Merkle root their sender signed with ML-DSA-65
//!   ([`protocol::resolve_dispute`]).
//! - Every check uses coins drawn by commit-reveal after the checked values are fixed.
//! - A message that does not arrive is asked for and answered on the chain, inside the session.
//!   Every aborted session blames a corrupt party, so corrupt parties end at most `f` sessions.
//! - Once the checks have passed, every party erases its seed, rows and messages, and only then
//!   does anything of `t̂` leave it. Nothing aborts after that. A party that posts something wrong
//!   in the output phase is slashed; one that posts nothing (as a party does that finality
//!   reached late) is listed as absent.
//! - `z` comes from shared randomness: with every key the session makes 34 sharings of degree `f`
//!   of uniform field elements `r` (dealt and extracted like every other sharing, never opened),
//!   which are stored and released with the shares of `ŝ`, and `z` is `r` read as an integer
//!   modulo `2^256` ([`release::z_from_shared`]). No hash and no assumption is involved: to an
//!   adversary with at most `f` shares `z` is uniform up to a statistical distance of `2^-143`.
//! - Release ([`release`]) decodes stored shares (uniquely, or by list decoding when they are
//!   packed), checks `KeyValid`, and gives out a key only when `2f + 1` votes agree, which is
//!   what fixes `z`.
#![forbid(unsafe_code)]

pub mod beacon;
pub mod bft;
pub mod ext;
pub mod field;
pub mod gs;
pub mod guard;
pub mod packed;
pub mod pool;
pub mod protocol;
pub mod release;
pub mod ring;
pub mod sharing;

pub use beacon::{BeaconError, BeaconValue, BootstrapOutcome, CommitRevealBootstrap, IteratedHashDelay};
pub use bft::{
    BftHarness, CommitCertificate, CommitEquivocationEvidence, CommitVote,
    FinalizedRoundOutcome, ForkEquivocationEvidence, ForkSimulationReport, InvalidShareEvidence,
    SealedSlotTx, SignedReleaseVote, ValidatorPubKey, ValidatorRoster, ValidatorSigner, VoteSignature,
    VoteVerifyError,
};
pub use guard::{GuardError, ReleaseGuard};
pub use pool::{KeyPool, PoolPublicEntry};
pub use protocol::{AbortReason, Adversary, AdvCtx, FnAdversary, Honest, Outgoing, Pid, RootPost, Round, Traffic};
pub use release::{ReleaseError, ReleaseReport, Share};

use field::{F, Q};
use protocol::{
    BITS_PER_KEY, BLIND, Committee, DisputeResult, Kind, OutputInput, OutputValue, Pki, Plan,
    SessionResult, Target, TypeSpec,
};
use pqtr_core::sha3_256;
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::LazyLock,
};

static ROOT_INV: LazyLock<Vec<F>> = LazyLock::new(|| {
    let mut t = vec![F(0); Q as usize];
    for c in 1..=Q / 2 {
        t[(F(c) * F(c)).0 as usize] = F(c).inv();
    }
    t
});

/// `1 / c` for the canonical square root `c in [1, 1664]` of a nonzero quadratic residue `y`.
pub(crate) fn canonical_root_inv(y: F) -> Option<F> {
    if y == F(0) {
        return None;
    }
    let inv = ROOT_INV[y.0 as usize];
    (inv != F(0)).then_some(inv)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Params {
    pub(crate) n: usize,
    pub(crate) f: usize,
    /// Slots per sharing during generation (keys per chunk) and per stored block. Both 1: unpacked.
    pub(crate) ell: usize,
    pub(crate) ell_s: usize,
    /// Packed generation: are most dealt shares defined by a seed? `None`: whichever is cheaper.
    pub(crate) prf: Option<bool>,
    /// Packed generation: fixes which members are collectors and kings (tests).
    pub(crate) rotation: Option<usize>,
}

/// The largest divisor of 768 that is at most `x` (and at least 1).
fn divisor_of_768_up_to(x: usize) -> usize {
    (1..=x.max(1)).rev().find(|w| 768 % w == 0).unwrap_or(1)
}

impl Params {
    /// `n` validators, privacy and corruption threshold `f = floor((n - 1) / 3) >= 1`, unpacked.
    pub fn new(n: usize) -> Option<Self> {
        (4..=3328).contains(&n).then_some(Self { n, f: (n - 1) / 3, ell: 1, ell_s: 1, prf: None, rotation: None })
    }

    /// Packed generation and storage with the default widths: `ell` is `floor(f / 3) + 1` rounded
    /// down to a divisor of 768 (12 at `n = 100`, 192 at `n = 2000`), and stored blocks are two
    /// thirds as wide (8 and 128), which keeps release list-decodable against `f` wrong votes at a
    /// small multiplicity (4 at most). Where slot points would meet member points (`n >= 3074`)
    /// the next narrower width that fits is taken, down to the unpacked protocol at `n = 3328`.
    /// For `n < 10` this is the unpacked protocol too.
    pub fn packed(n: usize) -> Option<Self> {
        let f = n.checked_sub(1)? / 3;
        let widest = (f / 3 + 1).min(3329usize.saturating_sub(n));
        (1..=widest.max(1)).rev().filter(|ell| 768 % ell == 0).find_map(|ell| Self::with_widths(n, ell, divisor_of_768_up_to(2 * ell / 3)))
    }

    /// Packed generation with `ell` keys per chunk and stored blocks of `ell_s` coefficients.
    /// Requirements: both widths divide 768 (so there are no padding slots anywhere) and
    /// `ell_s <= ell`; every posted polynomial is fixed by the honest shares
    /// (`f + 2 ell - 2 <= 2f`, which also gives the `2 (f + ell - 1) + 1 <= n` members that
    /// squaring needs); slot points and member points are distinct (`n + ell <= 3329`); `f` wrong
    /// votes among all `n` are list-decodable at release by the decoder as it is built, that is at
    /// a multiplicity of at most [`release::MAX_MULTIPLICITY`] (which needs a little more than
    /// `(n - f)^2 > n (f + ell_s - 1)`); and a release vote has an even number of elements.
    pub fn with_widths(n: usize, ell: usize, ell_s: usize) -> Option<Self> {
        let p = Self::new(n)?;
        let f = p.f;
        let ok = ell >= 1
            && ell_s >= 1
            && 768 % ell == 0
            && 768 % ell_s == 0
            && (768 / ell_s) % 2 == 0
            && ell_s <= ell
            && (ell == 1 || 2 * ell <= f + 2)
            && n + ell <= 3329
            && (ell_s == 1 || gs::gs_params(n, f + ell_s - 1, n - f, release::MAX_MULTIPLICITY).is_some());
        ok.then_some(Self { ell, ell_s, ..p })
    }

    /// Packed generation: define most dealt shares by a seed sent once per dealer and recipient
    /// (`true`), or send every share (`false`). The default is whichever is cheaper for the batch.
    pub fn with_seeded_dealing(self, on: bool) -> Self {
        Self { prf: Some(on), ..self }
    }

    /// Keys per chunk of a packed generation (1: unpacked).
    pub fn width(self) -> usize {
        self.ell
    }

    /// Coefficients per stored block (1: unpacked).
    pub fn stored_width(self) -> usize {
        self.ell_s
    }

    pub fn n(self) -> usize {
        self.n
    }

    pub fn f(self) -> usize {
        self.f
    }

    /// Sharing degree of stored keys: `f + ell_s - 1` (any `f` shares are independent of the key).
    pub fn degree(self) -> usize {
        self.f + self.ell_s - 1
    }

    /// Shares needed to reconstruct (`degree + 1`).
    pub fn threshold(self) -> usize {
        self.degree() + 1
    }

    /// Blocks per stored key: a release share has one element per block, then those of `r`.
    pub fn blocks(self) -> usize {
        768 / self.ell_s
    }

    /// Elements of a stored share of one key, which are those of a release share: one per block,
    /// then one per element of the shared randomness behind `z`.
    pub fn share_len(self) -> usize {
        self.blocks() + release::Z_ELEMS
    }

    /// Release share: [`Params::share_len`] canonical 12-bit values.
    pub fn release_bytes(self) -> usize {
        self.share_len() * 3 / 2
    }

    /// Agreeing votes a release needs: `2f + 1`. Fewer could be `f` wrong votes and `f` honest
    /// ones on a polynomial of the corrupt validators' choosing, which `KeyValid` catches for `ŝ`
    /// and nothing catches for the shared randomness behind `z`.
    pub fn release_quorum(self) -> usize {
        2 * self.f + 1
    }

    /// Minimum witnesses for [`InvalidShareEvidence`]: `2f + 1`. A block has `ell_s` slots that
    /// `KeyValid` binds (there are no padding slots), so `f` honest witnesses fix it, which is
    /// `2f` witnesses. A row of the shared randomness behind `z` has degree `f` and no bound slot,
    /// so it takes `f + 1` honest witnesses to fix it.
    pub fn evidence_min_witnesses(self) -> usize {
        self.release_quorum()
    }

    /// Generate one key with no corruption (convenience).
    pub fn generate(self, rho: [u8; 32]) -> Generated {
        let mut out = self
            .generate_keys(&[rho], &mut Honest)
            .expect("honest generation succeeds");
        let k = out.keys.pop().expect("one key");
        Generated { ek: k.ek, shares: k.shares, traffic: out.report.traffic }
    }

    /// The key-generation session among `members` (the validators not yet excluded), of which at
    /// most `corrupt_bound` are corrupt.
    /// The identifier of attempt `attempt` of the key-generation session that the chain scheduled
    /// under `context`: a function of public data only, so every validator computes the same one
    /// (and with it the same collectors and kings).
    pub fn keygen_session(self, context: &pqtr_core::Hash, rhos: &[[u8; 32]], attempt: usize) -> pqtr_core::Hash {
        let shape = [self.n as u64, self.ell as u64, self.ell_s as u64, rhos.len() as u64, attempt as u64].map(u64::to_le_bytes).concat();
        sha3_256(&[b"pqtr/mpc/v2/keygen", context, &shape, &sha3_256(&[&rhos.concat()])])
    }

    pub(crate) fn keygen_plan(self, session: pqtr_core::Hash, rhos: &[[u8; 32]], members: Vec<Pid>, corrupt_bound: usize, relay: BTreeSet<(Pid, Pid)>) -> Plan {
        let f = self.f;
        let main_rows = main_rows_for(rhos.len());
        let points: BTreeMap<Pid, F> = (0..self.n).map(|p| (p, F((p + 1) as u16))).collect();
        let com = Committee { members, degree: f, corrupt_bound };
        let types = vec![
            // The bit candidates, then per key the rows of the shared randomness behind `z`: uniform
            // sharings like the others, covered by the same degree check, never squared or opened.
            TypeSpec { dealers: 0, targets: vec![Target { committee: 0, degree: f, zero: false, slots: 1 }], rows: BLIND + main_rows + rhos.len() * release::Z_ELEMS },
            // Zero-secret degree-2f sharings: only the blind of the square check and their own blind.
            // The square shares themselves are masked by pairwise mask streams, not by dealt sharings.
            TypeSpec { dealers: 0, targets: vec![Target { committee: 0, degree: 2 * f, zero: true, slots: 1 }], rows: 2 * BLIND },
        ];
        Plan::new(session, Kind::KeyGen { rhos: rhos.to_vec(), main_rows }, vec![com], types, relay, points)
    }

    /// The packed key-generation session among `members`, of which at most `corrupt_bound` are
    /// corrupt. Generation runs at privacy `corrupt_bound` (every excluded validator was corrupt,
    /// so that many fewer remain); stored shares always have privacy `f`.
    pub(crate) fn keygen_plan_packed(self, session: pqtr_core::Hash, rhos: &[[u8; 32]], members: Vec<Pid>, corrupt_bound: usize, relay: BTreeSet<(Pid, Pid)>) -> Plan {
        let points: BTreeMap<Pid, F> = (0..self.n).map(|p| (p, F((p + 1) as u16))).collect();
        let pk = packed::Packed::new(&session, self.ell, self.ell_s, rhos, &members, &points, corrupt_bound, self.f, self.prf, self.rotation);
        let com = Committee { members, degree: self.f, corrupt_bound };
        let mut plan = Plan::new(session, Kind::KeyGenPacked, vec![com], Vec::new(), relay, points);
        plan.packed = Some(Box::new(pk));
        plan
    }

    /// The layout of a packed session of all `n` validators for `keys` keys: degrees, collectors,
    /// kings, dealt families and message lengths (`None` for unpacked parameters).
    pub fn packed_layout(self, keys: usize) -> Option<packed::Packed> {
        (self.ell > 1).then(|| *self.keygen_plan_packed([0; 32], &vec![[0; 32]; keys], (0..self.n).collect(), self.f, BTreeSet::new()).packed.expect("packed"))
    }

    /// Dealer-free generation of `rhos.len()` keys in one batch against `adv`, in a simulation that
    /// has no chain to take the session's context from: a random value stands for it. See
    /// [`Params::generate_keys_in`].
    pub fn generate_keys(self, rhos: &[[u8; 32]], adv: &mut dyn Adversary) -> Result<KeyGenOutput, GenError> {
        let mut context = [0u8; 32];
        getrandom::fill(&mut context).expect("OS randomness");
        self.generate_keys_in(&context, rhos, adv)
    }

    /// Dealer-free generation of `rhos.len()` keys in one batch against `adv`, re-running the
    /// abortable preprocessing after each identified deviation. Returns once the output phase is
    /// reached (exactly once per call). Packed generation makes keys in chunks of `ell`; if
    /// `rhos.len()` is not a multiple, the last chunk is filled with keys that are thrown away.
    ///
    /// `context` is a public value that the chain fixes for this session and never uses for
    /// another (the hash of the block that schedules it, a beacon output). Session identifiers
    /// follow from it ([`Params::keygen_session`]), so no party chooses them.
    pub fn generate_keys_in(self, context: &pqtr_core::Hash, rhos: &[[u8; 32]], adv: &mut dyn Adversary) -> Result<KeyGenOutput, GenError> {
        assert!(!rhos.is_empty());
        let k = rhos.len();
        let pki = Pki::new(b"keygen", self.n);
        let f = self.f;
        let roster = vec![(0..self.n).collect::<Vec<_>>()];
        let (value, mut report) = run_with_elimination(&[f], &roster, &pki, adv, |attempt, active, bounds, relay| {
            let session = self.keygen_session(context, rhos, attempt);
            if self.ell > 1 {
                self.keygen_plan_packed(session, rhos, active[0].clone(), bounds[0], relay.clone())
            } else {
                self.keygen_plan(session, rhos, active[0].clone(), bounds[0], relay.clone())
            }
        }, || OutputInput::KeyGen)?;
        report.traffic.keys = k;
        let OutputValue::KeyGen { t_hat, s_hat } = value else { unreachable!() };
        let len = self.share_len();
        let keys = (0..k)
            .map(|key| {
                let mut ek = [0u8; 1184];
                ring::encode(&t_hat[key * 768..(key + 1) * 768], &mut ek[..1152]);
                ek[1152..].copy_from_slice(&rhos[key]);
                let shares = s_hat
                    .iter()
                    .map(|(&p, s)| Share::from_raw(p, s[key * len..(key + 1) * len].to_vec()))
                    .collect();
                GeneratedKey { ek, shares }
            })
            .collect();
        Ok(KeyGenOutput { keys, report })
    }
}

/// Main bit-candidate rows for `k` keys: `k * 6144` plus a margin for rows with `y = 0`
/// (probability `1/3329` each). The margin is mean + 10 standard deviations + 32.
pub(crate) fn main_rows_for(k: usize) -> usize {
    let need = k * BITS_PER_KEY;
    let mean = need as f64 / Q as f64;
    need + (mean + 10.0 * mean.sqrt()).ceil() as usize + 32
}

pub struct Generated {
    pub ek: [u8; 1184],
    pub shares: Vec<Share>,
    pub traffic: Traffic,
}

pub struct GeneratedKey {
    pub ek: [u8; 1184],
    /// Shares of `ŝ` and of the randomness behind `z` of every validator that took part (excluded
    /// validators hold none).
    pub shares: Vec<Share>,
}

pub struct KeyGenOutput {
    pub keys: Vec<GeneratedKey>,
    pub report: RunReport,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GenError {
    /// More deviations than `f` corrupt parties could produce, or the attempt budget ran out.
    TooManyFaults,
    /// The output phase could not decode (only if a check was passed, probability at most 3329^-13 per check).
    OutputUndecodable,
    /// Cross-committee resharing of packed shares is not built.
    PackedReshare,
}

#[derive(Clone, Debug)]
pub struct AttemptLog {
    pub reason: Option<AbortReason>,
    pub dispute: DisputeResult,
    /// Whether this attempt reached the output phase (at most one attempt per run does).
    pub reached_output: bool,
}

#[derive(Clone, Debug, Default)]
pub struct RunReport {
    pub attempts: Vec<AttemptLog>,
    /// Parties excluded as provably deviating (`blamed`) or in disputes with more than the corrupt bound.
    pub excluded: BTreeSet<Pid>,
    /// Parties with slashable evidence: blamed in an aborted attempt, or a wrong post in the
    /// output phase.
    pub slashed: BTreeSet<Pid>,
    /// Parties that posted nothing where a post was due in the output phase: they took no part in
    /// the opening, or went silent in it. A validator that finality reached later than `Δ` looks
    /// exactly like this, so it is no evidence and nobody is slashed for it. The session finished
    /// without them, and they hold their shares of the keys.
    pub absent: BTreeSet<Pid>,
    /// Pairs with a complaint between them (one of each pair is corrupt; neither is slashed).
    pub pairs: BTreeSet<(Pid, Pid)>,
    pub traffic: Traffic,
}

/// Drive sessions until one reaches its output phase. `roster[c]` lists committee `c`'s parties,
/// `f[c]` its corruption threshold. After an abort: blamed parties are excluded; pairs with a
/// complaint between them talk over the chain from then on; a party in such pairs with more
/// parties than could be corrupt is excluded.
///
/// Every abort blames at least one party, and only corrupt parties are blamed (a message that
/// does not arrive is answered on the chain, [`protocol::Round::Complain`]; it does not end the
/// session). So at most `f` attempts are aborted by corrupt parties. The only abort without blame
/// is a session with too few usable rows, which has probability below `2^-160` per session.
pub(crate) fn run_with_elimination<'i>(
    f: &[usize],
    roster: &[Vec<Pid>],
    pki: &Pki,
    adv: &mut dyn Adversary,
    mut make_plan: impl FnMut(usize, &[Vec<Pid>], &[usize], &BTreeSet<(Pid, Pid)>) -> Plan,
    mut input: impl FnMut() -> OutputInput<'i>,
) -> Result<(OutputValue, RunReport), GenError> {
    let mut report = RunReport::default();
    let total_f: usize = f.iter().sum();
    let max_attempts = total_f + 1 + 8;
    for attempt in 0..max_attempts {
        let active: Vec<Vec<Pid>> = roster
            .iter()
            .map(|c| c.iter().copied().filter(|p| !report.excluded.contains(p)).collect())
            .collect();
        let mut bounds = Vec::with_capacity(f.len());
        for (c, members) in roster.iter().enumerate() {
            let gone = members.len() - active[c].len();
            if gone > f[c] {
                return Err(GenError::TooManyFaults);
            }
            bounds.push(f[c] - gone);
        }
        let plan = make_plan(attempt, &active, &bounds, &report.pairs);
        let result = protocol::run_session(&plan, pki, adv, input(), &mut report.traffic);
        match result {
            SessionResult::Done { value, slashed, absent, pairs } => {
                report.slashed.extend(slashed);
                report.absent.extend(absent);
                report.pairs.extend(pairs);
                report.attempts.push(AttemptLog { reason: None, dispute: DisputeResult::default(), reached_output: true });
                return Ok((value, report));
            }
            SessionResult::OutputUndecodable => {
                report.attempts.push(AttemptLog { reason: None, dispute: DisputeResult::default(), reached_output: true });
                return Err(GenError::OutputUndecodable);
            }
            SessionResult::Aborted { reason, dispute } => {
                if std::env::var_os("PQTR_TRACE").is_some() {
                    eprintln!("attempt {attempt}: {reason:?} blamed {:?} pairs {:?} (excluded so far {:?}, corrupt {:?})", dispute.blamed, dispute.pairs, report.excluded, adv.corrupt());
                }
                report.excluded.extend(dispute.blamed.iter().copied());
                report.slashed.extend(dispute.blamed.iter().copied());
                report.pairs.extend(dispute.pairs.iter().copied());
                let remaining_bound: usize = total_f - report.excluded.len().min(total_f);
                let mut count: BTreeMap<Pid, usize> = BTreeMap::new();
                for &(a, b) in &report.pairs {
                    if !report.excluded.contains(&a) && !report.excluded.contains(&b) {
                        *count.entry(a).or_default() += 1;
                        *count.entry(b).or_default() += 1;
                    }
                }
                for (p, c) in count {
                    if c > remaining_bound {
                        report.excluded.insert(p);
                    }
                }
                report.attempts.push(AttemptLog { reason: Some(reason), dispute, reached_output: false });
            }
        }
    }
    Err(GenError::TooManyFaults)
}

#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_audit;
#[cfg(test)]
mod tests_packed;
