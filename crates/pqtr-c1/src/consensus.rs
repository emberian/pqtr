//! Tendermint consensus (Buchman-Kwon-Milosevic, arXiv:1807.04938, Algorithm 1), one state
//! machine per validator. Line numbers in comments refer to that algorithm.
//!
//! "2f + 1" in the algorithm is [`Setup::quorum`] here, which equals `2f + 1` at `n = 3f + 1`.
//! Votes can carry an extension (the CometBFT vote-extension pattern, spec §6 option (b)). The
//! vote signature does not cover the extension, and this module never looks at it: vote validity
//! cannot depend on it.

use crate::chain::Tx;
use crate::msg::{Hasher, Roster, Signable, Signed};
use crate::params::Setup;
use pqtr_core::Hash;
use std::collections::BTreeMap;
use std::sync::Arc;

/// Most transactions a proposer puts in one block.
pub const MAX_BLOCK_TXS: usize = 4096;

#[derive(Clone, Debug)]
pub struct Block {
    pub height: u64,
    pub payload: Vec<u8>,
    /// Transactions (`chain::Tx`): the transcripts of the Prep sessions and the posted keys.
    /// This module never looks inside them: a block is valid whatever they are.
    pub txs: Vec<Tx>,
    id: std::sync::OnceLock<Hash>,
}

impl PartialEq for Block {
    fn eq(&self, other: &Self) -> bool {
        self.id() == other.id()
    }
}

impl Eq for Block {}

impl Block {
    /// A block without transactions.
    pub fn new(height: u64, payload: Vec<u8>) -> Self {
        Self::with_txs(height, payload, Vec::new())
    }

    pub fn with_txs(height: u64, payload: Vec<u8>, txs: Vec<Tx>) -> Self {
        Self {
            height,
            payload,
            txs,
            id: std::sync::OnceLock::new(),
        }
    }

    /// `id(v)`. It binds the transactions and their order. Computed once: a block is not
    /// changed after it is built.
    pub fn id(&self) -> Hash {
        *self.id.get_or_init(|| {
            let mut h = Hasher::new(b"c1v2/block-id")
                .u64(self.height)
                .bytes(&self.payload)
                .u64(self.txs.len() as u64);
            for tx in &self.txs {
                h = h.hash(&tx.digest());
            }
            h.finish()
        })
    }

    /// The outcome digest `X(v)` that names the release key (spec §6). Derived from the block.
    pub fn outcome(&self) -> Hash {
        Hasher::new(b"c1v2/outcome").bytes(&self.payload).finish()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum VoteKind {
    Prevote,
    Precommit,
}

/// What every consensus signature is bound to: the chain, the epoch and the validator set.
/// A vote or a certificate from another chain, another epoch or another roster does not verify
/// here, even under the same signing keys.
pub fn consensus_domain(setup: &Setup, roster: &Roster) -> Hash {
    Hasher::new(b"c1v2/consensus-domain")
        .u64(setup.chain_id)
        .u64(setup.epoch)
        .hash(&roster.id)
        .finish()
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Vote {
    /// [`consensus_domain`].
    pub domain: Hash,
    pub kind: VoteKind,
    pub height: u64,
    pub round: u32,
    /// `None` is a vote for nil.
    pub block_id: Option<Hash>,
}

impl Signable for Vote {
    const CTX: &'static [u8] = b"c1v2/vote";
    fn body_digest(&self) -> Hash {
        let h = Hasher::new(Self::CTX)
            .hash(&self.domain)
            .u64(self.kind as u64)
            .u64(self.height)
            .u64(self.round as u64);
        match &self.block_id {
            None => h.u64(0).finish(),
            Some(id) => h.u64(1).hash(id).finish(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Proposal {
    /// [`consensus_domain`].
    pub domain: Hash,
    pub height: u64,
    pub round: u32,
    pub block: Arc<Block>,
    /// `validRound`, -1 if none.
    pub valid_round: i32,
}

impl Signable for Proposal {
    const CTX: &'static [u8] = b"c1v2/proposal";
    fn body_digest(&self) -> Hash {
        Hasher::new(Self::CTX)
            .hash(&self.domain)
            .u64(self.height)
            .u64(self.round as u64)
            .hash(&self.block.id())
            .u64(self.valid_round as i64 as u64)
            .finish()
    }
}

/// `DC_h`: the decided block and a quorum of precommits for it in one round (spec §6).
#[derive(Clone, Debug)]
pub struct DecisionCert {
    pub height: u64,
    pub round: u32,
    pub block: Arc<Block>,
    pub precommits: Vec<Arc<Signed<Vote>>>,
}

impl DecisionCert {
    /// At least a quorum of distinct validators signed `PRECOMMIT(height, round, id(block))`.
    pub fn verify(&self, setup: &Setup, roster: &Roster) -> bool {
        if self.block.height != self.height {
            return false;
        }
        let id = self.block.id();
        let domain = consensus_domain(setup, roster);
        let mut seen = vec![false; setup.n];
        let mut count = 0usize;
        for pc in &self.precommits {
            let v = &pc.body;
            if pc.signer >= setup.n
                || seen[pc.signer]
                || v.domain != domain
                || v.kind != VoteKind::Precommit
                || v.height != self.height
                || v.round != self.round
                || v.block_id != Some(id)
                || !pc.verify(roster)
            {
                continue;
            }
            seen[pc.signer] = true;
            count += 1;
        }
        count >= setup.quorum()
    }

    /// Digest of this certificate. Two validators can hold different certificates for the same
    /// decision (other round, other signers), so this is not comparable across validators.
    pub fn digest(&self) -> Hash {
        let mut signers: Vec<u64> = self.precommits.iter().map(|p| p.signer as u64).collect();
        signers.sort_unstable();
        Hasher::new(b"c1v2/dc")
            .u64(self.height)
            .u64(self.round as u64)
            .hash(&self.block.id())
            .u64s(&signers)
            .finish()
    }

    pub fn wire_bytes(&self) -> usize {
        8 + 4 + 8 + self.block.payload.len() + self.precommits.len() * (4 + pqtr_core::sig::SIG_LEN)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum TimeoutKind {
    Propose,
    Prevote,
    Precommit,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Timeout {
    pub kind: TimeoutKind,
    pub height: u64,
    pub round: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Step {
    Propose,
    Prevote,
    Precommit,
}

#[derive(Clone, Debug)]
pub enum TmOut {
    Proposal(Arc<Signed<Proposal>>),
    Vote(Arc<Signed<Vote>>),
    Schedule(Timeout),
    /// `OnTimeoutPrecommit` moved this validator to the next round of `height`.
    RoundTimedOut {
        height: u64,
        round: u32,
    },
    Decided(Arc<DecisionCert>),
}

/// What a validator keeps on stable storage of its consensus state, written before any vote or
/// proposal it signs leaves (`store::Key::Consensus`): its round, the messages it signed in that
/// round, its lock and its valid value (lines 36-43, which the safety of Tendermint rests on).
/// A validator that restarts from it continues in that round with those messages, sent again
/// as they are, and signs no other message in it or in an earlier round of the height.
///
/// Resuming in the next round instead would be safe and is not live: the others may be waiting
/// in this round for this validator's precommit (no timeout starts before `2f + 1` precommits,
/// line 47), and one validator in a higher round does not move them (line 55 needs `f + 1`).
#[derive(Clone, Debug)]
pub struct ConsensusRecord {
    pub height: u64,
    /// The round this validator was in when it last signed.
    pub round: u32,
    /// Its prevote and precommit of that round, those it has signed.
    pub votes: Vec<Arc<Signed<Vote>>>,
    /// Its proposal of that round, if it is the proposer and has proposed.
    pub proposal: Option<Arc<Signed<Proposal>>>,
    pub locked: Option<(Arc<Block>, u32)>,
    pub valid: Option<(Arc<Block>, u32)>,
}

#[derive(Default)]
struct RoundState {
    proposal: Option<Arc<Signed<Proposal>>>,
    prevotes: BTreeMap<usize, Arc<Signed<Vote>>>,
    precommits: BTreeMap<usize, Arc<Signed<Vote>>>,
    prevote_timeout_scheduled: bool,
    precommit_timeout_scheduled: bool,
    polka_handled: bool,
}

impl RoundState {
    fn count(votes: &BTreeMap<usize, Arc<Signed<Vote>>>, id: &Option<Hash>) -> usize {
        votes.values().filter(|v| v.body.block_id == *id).count()
    }
}

pub struct Tendermint {
    domain: Hash,
    n: usize,
    f: usize,
    quorum: usize,
    me: usize,
    pub height: u64,
    pub round: u32,
    step: Step,
    locked: Option<(Arc<Block>, u32)>,
    valid: Option<(Arc<Block>, u32)>,
    rounds: BTreeMap<u32, RoundState>,
    /// Messages for heights above the current one, replayed when the height is reached.
    future_proposals: Vec<Arc<Signed<Proposal>>>,
    future_votes: Vec<Arc<Signed<Vote>>>,
    pub decisions: BTreeMap<u64, Arc<DecisionCert>>,
    /// Consensus stops after deciding this height.
    pub last_height: u64,
    started: bool,
    /// Prefix of the payload this validator proposes (`getValue()`).
    pub payload_tag: Vec<u8>,
    /// Transactions waiting for a block. A proposal of this validator carries the first
    /// [`MAX_BLOCK_TXS`] of them; the owner removes what a decided block included.
    pub pending_txs: Vec<Tx>,
    /// A vote or proposal was signed since the owner last took [`Self::take_signed`].
    signed: bool,
}

/// The proposals and the votes of one height ([`Tendermint::held_messages`]).
pub type HeldMessages = (Vec<Arc<Signed<Proposal>>>, Vec<Arc<Signed<Vote>>>);

pub fn proposer(n: usize, height: u64, round: u32) -> usize {
    ((height + round as u64) % n as u64) as usize
}

impl Tendermint {
    pub fn new(setup: &Setup, roster: &Roster, me: usize) -> Self {
        Self {
            domain: consensus_domain(setup, roster),
            n: setup.n,
            f: setup.f,
            quorum: setup.quorum(),
            me,
            height: 0,
            round: 0,
            step: Step::Propose,
            locked: None,
            valid: None,
            rounds: BTreeMap::new(),
            future_proposals: Vec::new(),
            future_votes: Vec::new(),
            decisions: BTreeMap::new(),
            last_height: u64::MAX,
            started: false,
            payload_tag: Vec::new(),
            pending_txs: Vec::new(),
            signed: false,
        }
    }

    /// Whether a vote or proposal was signed since the last call. The owner writes
    /// [`Self::record`] to stable storage before it lets any of them leave.
    pub fn take_signed(&mut self) -> bool {
        std::mem::take(&mut self.signed)
    }

    /// The state that must survive a restart.
    pub fn record(&self) -> ConsensusRecord {
        let rs = self.rounds.get(&self.round);
        let me = self.me;
        ConsensusRecord {
            height: self.height,
            round: self.round,
            votes: rs.map_or(Vec::new(), |rs| {
                rs.prevotes
                    .get(&me)
                    .into_iter()
                    .chain(rs.precommits.get(&me))
                    .cloned()
                    .collect()
            }),
            proposal: rs
                .and_then(|rs| rs.proposal.clone())
                .filter(|p| p.signer == me),
            locked: self.locked.clone(),
            valid: self.valid.clone(),
        }
    }

    /// Continue from a record after a restart: at `rec.height`, in `rec.round`, with the
    /// messages signed there restored and sent again, the step they imply (propose, prevote or
    /// precommit done), and the lock and the valid value restored. What arrived for this height
    /// before is replayed as in [`Self::start`].
    pub fn resume(&mut self, sk: &pqtr_core::sig::SigningKey, rec: &ConsensusRecord) -> Vec<TmOut> {
        let mut out = Vec::new();
        self.started = true;
        self.height = rec.height;
        self.locked = rec.locked.clone();
        self.valid = rec.valid.clone();
        self.rounds.clear();
        if self.height > self.last_height {
            return out;
        }
        self.round = rec.round;
        self.step = Step::Propose;
        let rs = self.rounds.entry(rec.round).or_default();
        if let Some(p) = &rec.proposal {
            rs.proposal = Some(p.clone());
            out.push(TmOut::Proposal(p.clone()));
        }
        for v in &rec.votes {
            match v.body.kind {
                VoteKind::Prevote => {
                    rs.prevotes.insert(self.me, v.clone());
                    self.step = self.step.max(Step::Prevote);
                }
                VoteKind::Precommit => {
                    rs.precommits.insert(self.me, v.clone());
                    self.step = Step::Precommit;
                }
            }
            out.push(TmOut::Vote(v.clone()));
        }
        if self.step == Step::Propose && proposer(self.n, self.height, self.round) != self.me {
            out.push(TmOut::Schedule(Timeout {
                kind: TimeoutKind::Propose,
                height: self.height,
                round: self.round,
            }));
        }
        let proposals = std::mem::take(&mut self.future_proposals);
        let votes = std::mem::take(&mut self.future_votes);
        for p in proposals {
            self.store_proposal(p);
        }
        for v in votes {
            self.store_vote(v);
        }
        self.run_rules(sk, &mut out);
        out
    }

    /// The proposals and votes held for the current height, of every signer. A validator that
    /// restarted asks for them: to see whether it signed more than its record says, and to
    /// learn the rounds it missed (a proposal that carries a valid round is accepted only with
    /// the prevotes of that round, line 28).
    pub fn held_messages(&self) -> HeldMessages {
        let mut proposals = Vec::new();
        let mut votes = Vec::new();
        for rs in self.rounds.values() {
            proposals.extend(rs.proposal.iter().cloned());
            votes.extend(rs.prevotes.values().cloned());
            votes.extend(rs.precommits.values().cloned());
        }
        (proposals, votes)
    }

    pub fn is_running(&self) -> bool {
        self.started && self.height <= self.last_height
    }

    fn get_value(&self) -> Arc<Block> {
        let mut payload = self.payload_tag.clone();
        payload.extend_from_slice(
            format!(
                "block h={} proposer={} r={}",
                self.height, self.me, self.round
            )
            .as_bytes(),
        );
        let txs = self
            .pending_txs
            .iter()
            .take(MAX_BLOCK_TXS)
            .cloned()
            .collect();
        Arc::new(Block::with_txs(self.height, payload, txs))
    }

    fn vote(
        &mut self,
        sk: &pqtr_core::sig::SigningKey,
        kind: VoteKind,
        block_id: Option<Hash>,
        out: &mut Vec<TmOut>,
    ) {
        let v = Arc::new(Signed::sign(
            Vote {
                domain: self.domain,
                kind,
                height: self.height,
                round: self.round,
                block_id,
            },
            self.me,
            sk,
        ));
        let rs = self.rounds.entry(self.round).or_default();
        match kind {
            VoteKind::Prevote => rs.prevotes.insert(self.me, v.clone()),
            VoteKind::Precommit => rs.precommits.insert(self.me, v.clone()),
        };
        self.signed = true;
        out.push(TmOut::Vote(v));
    }

    /// Begin consensus at `height`.
    pub fn start(&mut self, sk: &pqtr_core::sig::SigningKey, height: u64) -> Vec<TmOut> {
        let mut out = Vec::new();
        self.started = true;
        self.height = height;
        self.locked = None;
        self.valid = None;
        self.rounds.clear();
        if self.height > self.last_height {
            return out;
        }
        self.start_round(sk, 0, &mut out);
        // Replay what arrived early for this height.
        let proposals = std::mem::take(&mut self.future_proposals);
        let votes = std::mem::take(&mut self.future_votes);
        for p in proposals {
            self.store_proposal(p);
        }
        for v in votes {
            self.store_vote(v);
        }
        self.run_rules(sk, &mut out);
        out
    }

    /// Line 11.
    fn start_round(&mut self, sk: &pqtr_core::sig::SigningKey, round: u32, out: &mut Vec<TmOut>) {
        self.round = round;
        self.step = Step::Propose;
        if proposer(self.n, self.height, round) == self.me {
            let (block, valid_round) = match &self.valid {
                Some((b, r)) => (b.clone(), *r as i32),
                None => (self.get_value(), -1),
            };
            let p = Arc::new(Signed::sign(
                Proposal {
                    domain: self.domain,
                    height: self.height,
                    round,
                    block,
                    valid_round,
                },
                self.me,
                sk,
            ));
            self.rounds.entry(round).or_default().proposal = Some(p.clone());
            self.signed = true;
            out.push(TmOut::Proposal(p));
        } else {
            out.push(TmOut::Schedule(Timeout {
                kind: TimeoutKind::Propose,
                height: self.height,
                round,
            }));
        }
    }

    fn store_proposal(&mut self, p: Arc<Signed<Proposal>>) {
        let b = &p.body;
        if b.domain != self.domain {
            return;
        }
        if b.height > self.height {
            if self.future_proposals.len() < 4 * self.n {
                self.future_proposals.push(p);
            }
            return;
        }
        if b.height != self.height
            || p.signer != proposer(self.n, b.height, b.round)
            || b.block.height != b.height
            || b.valid_round >= b.round as i32
        {
            return;
        }
        if !self.admit_round(p.signer, b.round) {
            return;
        }
        let rs = self.rounds.entry(b.round).or_default();
        if rs.proposal.is_none() {
            rs.proposal = Some(p);
        }
    }

    /// Whether a message of `signer` for `round` of the current height is stored.
    ///
    /// Rounds up to the current one are always stored. Above it, a signer has messages in at
    /// most one round, the highest it has spoken in: a message for a higher round evicts its
    /// messages in lower future rounds, and one for a lower future round is dropped. So the
    /// state for future rounds is at most one round per signer, whatever rounds the messages
    /// name (a round is a `u32` the sender chooses).
    ///
    /// Why this rule and not a window above the current round: a validator that fell behind
    /// before GST catches up through line 55 (`f + 1` validators in one higher round), however
    /// far ahead the others are, and a window would drop exactly those messages. An honest
    /// validator's latest messages are in its current round, so once the honest validators
    /// that are not behind share a round, their `2f >= f + 1` latest messages are all kept in
    /// it. A lower-round message that arrives after a higher one of the same signer is lost;
    /// what it could have completed is a decision in that lower round, and a decision reaches
    /// a late validator as a decision certificate.
    fn admit_round(&mut self, signer: usize, round: u32) -> bool {
        if round <= self.round {
            return true;
        }
        let speaks = |rs: &RoundState| {
            rs.prevotes.contains_key(&signer)
                || rs.precommits.contains_key(&signer)
                || rs.proposal.as_ref().is_some_and(|p| p.signer == signer)
        };
        let highest = self
            .rounds
            .range(self.round + 1..)
            .filter(|(_, rs)| speaks(rs))
            .map(|(&r, _)| r)
            .next_back();
        match highest {
            Some(h) if round < h => false,
            Some(h) if round > h => {
                let lower: Vec<u32> = self
                    .rounds
                    .range(self.round + 1..round)
                    .map(|(&r, _)| r)
                    .collect();
                for r in lower {
                    let rs = self.rounds.get_mut(&r).unwrap();
                    rs.prevotes.remove(&signer);
                    rs.precommits.remove(&signer);
                    if rs.proposal.as_ref().is_some_and(|p| p.signer == signer) {
                        rs.proposal = None;
                    }
                    if rs.prevotes.is_empty() && rs.precommits.is_empty() && rs.proposal.is_none() {
                        self.rounds.remove(&r);
                    }
                }
                true
            }
            _ => true,
        }
    }

    /// Number of rounds of the current height that hold any state.
    pub fn stored_rounds(&self) -> usize {
        self.rounds.len()
    }

    pub fn round(&self) -> u32 {
        self.round
    }

    fn store_vote(&mut self, v: Arc<Signed<Vote>>) {
        let b = &v.body;
        if b.domain != self.domain {
            return;
        }
        if b.height > self.height {
            // At most 8 buffered votes per signer, so no signer can fill the buffer for others.
            let from_signer = self
                .future_votes
                .iter()
                .filter(|x| x.signer == v.signer)
                .count();
            if v.signer < self.n && from_signer < 8 {
                self.future_votes.push(v);
            }
            return;
        }
        if b.height != self.height || v.signer >= self.n {
            return;
        }
        if !self.admit_round(v.signer, b.round) {
            return;
        }
        let rs = self.rounds.entry(b.round).or_default();
        let slot = match b.kind {
            VoteKind::Prevote => &mut rs.prevotes,
            VoteKind::Precommit => &mut rs.precommits,
        };
        slot.entry(v.signer).or_insert(v);
    }

    /// A proposal arrived. The caller has checked the signature.
    pub fn on_proposal(
        &mut self,
        sk: &pqtr_core::sig::SigningKey,
        p: Arc<Signed<Proposal>>,
    ) -> Vec<TmOut> {
        let mut out = Vec::new();
        self.store_proposal(p);
        if self.is_running() {
            self.run_rules(sk, &mut out);
        }
        out
    }

    /// A vote arrived. The caller has checked the signature.
    pub fn on_vote(&mut self, sk: &pqtr_core::sig::SigningKey, v: Arc<Signed<Vote>>) -> Vec<TmOut> {
        let mut out = Vec::new();
        self.store_vote(v);
        if self.is_running() {
            self.run_rules(sk, &mut out);
        }
        out
    }

    pub fn on_timeout(&mut self, sk: &pqtr_core::sig::SigningKey, t: Timeout) -> Vec<TmOut> {
        let mut out = Vec::new();
        if !self.is_running() || t.height != self.height || t.round != self.round {
            return out;
        }
        match t.kind {
            // Line 57.
            TimeoutKind::Propose if self.step == Step::Propose => {
                self.vote(sk, VoteKind::Prevote, None, &mut out);
                self.step = Step::Prevote;
            }
            // Line 61.
            TimeoutKind::Prevote if self.step == Step::Prevote => {
                self.vote(sk, VoteKind::Precommit, None, &mut out);
                self.step = Step::Precommit;
            }
            // Line 65.
            TimeoutKind::Precommit => {
                out.push(TmOut::RoundTimedOut {
                    height: self.height,
                    round: self.round,
                });
                self.start_round(sk, self.round + 1, &mut out);
            }
            _ => {}
        }
        self.run_rules(sk, &mut out);
        out
    }

    /// A verified decision certificate for the current height: adopt the decision.
    pub fn on_decision_cert(
        &mut self,
        sk: &pqtr_core::sig::SigningKey,
        dc: Arc<DecisionCert>,
    ) -> Vec<TmOut> {
        let mut out = Vec::new();
        if dc.height != self.height || self.decisions.contains_key(&dc.height) || !self.started {
            return out;
        }
        self.decide(sk, dc, &mut out);
        out
    }

    fn decide(
        &mut self,
        sk: &pqtr_core::sig::SigningKey,
        dc: Arc<DecisionCert>,
        out: &mut Vec<TmOut>,
    ) {
        self.decisions.insert(dc.height, dc.clone());
        out.push(TmOut::Decided(dc));
        let next = self.height + 1;
        out.extend(self.start(sk, next));
    }

    fn run_rules(&mut self, sk: &pqtr_core::sig::SigningKey, out: &mut Vec<TmOut>) {
        loop {
            if !self.is_running() {
                return;
            }
            let h = self.height;
            // Line 49: a proposal and a quorum of precommits for it, in any round.
            let mut decided = None;
            for (&r, rs) in &self.rounds {
                if let Some(p) = &rs.proposal {
                    let id = Some(p.body.block.id());
                    if RoundState::count(&rs.precommits, &id) >= self.quorum {
                        let precommits = rs
                            .precommits
                            .values()
                            .filter(|v| v.body.block_id == id)
                            .cloned()
                            .collect();
                        decided = Some(Arc::new(DecisionCert {
                            height: h,
                            round: r,
                            block: p.body.block.clone(),
                            precommits,
                        }));
                        break;
                    }
                }
            }
            if let Some(dc) = decided {
                self.decide(sk, dc, out);
                return;
            }
            // Line 55: f + 1 validators are in a higher round.
            let mut skip_to = None;
            for (&r, rs) in self.rounds.range(self.round + 1..) {
                let mut senders: Vec<usize> = rs
                    .prevotes
                    .keys()
                    .chain(rs.precommits.keys())
                    .copied()
                    .collect();
                if let Some(p) = &rs.proposal {
                    senders.push(p.signer);
                }
                senders.sort_unstable();
                senders.dedup();
                if senders.len() >= self.f + 1 {
                    skip_to = Some(r);
                }
            }
            if let Some(r) = skip_to {
                self.start_round(sk, r, out);
                continue;
            }
            let round = self.round;
            let rs = self.rounds.entry(round).or_default();
            let proposal = rs.proposal.clone();
            // Lines 22 and 28.
            if self.step == Step::Propose {
                if let Some(p) = &proposal {
                    let block = &p.body.block;
                    let id = block.id();
                    let vr = p.body.valid_round;
                    let locked_ok = |limit: i64| match &self.locked {
                        None => true,
                        Some((lb, lr)) => (*lr as i64) <= limit || lb.id() == id,
                    };
                    let decision = if vr == -1 {
                        Some(locked_ok(-1))
                    } else {
                        let polka = self
                            .rounds
                            .get(&(vr as u32))
                            .map(|x| RoundState::count(&x.prevotes, &Some(id)))
                            .unwrap_or(0)
                            >= self.quorum;
                        polka.then(|| locked_ok(vr as i64))
                    };
                    if let Some(accept) = decision {
                        self.vote(sk, VoteKind::Prevote, accept.then_some(id), out);
                        self.step = Step::Prevote;
                        continue;
                    }
                }
            }
            let rs = self.rounds.entry(round).or_default();
            // Line 34.
            if self.step == Step::Prevote
                && rs.prevotes.len() >= self.quorum
                && !rs.prevote_timeout_scheduled
            {
                rs.prevote_timeout_scheduled = true;
                out.push(TmOut::Schedule(Timeout {
                    kind: TimeoutKind::Prevote,
                    height: h,
                    round,
                }));
            }
            // Line 36.
            if self.step >= Step::Prevote && !rs.polka_handled {
                if let Some(p) = &proposal {
                    let id = Some(p.body.block.id());
                    if RoundState::count(&rs.prevotes, &id) >= self.quorum {
                        rs.polka_handled = true;
                        let block = p.body.block.clone();
                        self.valid = Some((block.clone(), round));
                        if self.step == Step::Prevote {
                            self.locked = Some((block, round));
                            self.vote(sk, VoteKind::Precommit, id, out);
                            self.step = Step::Precommit;
                        }
                        continue;
                    }
                }
            }
            let rs = self.rounds.entry(round).or_default();
            // Line 44.
            if self.step == Step::Prevote && RoundState::count(&rs.prevotes, &None) >= self.quorum {
                self.vote(sk, VoteKind::Precommit, None, out);
                self.step = Step::Precommit;
                continue;
            }
            let rs = self.rounds.entry(round).or_default();
            // Line 47.
            if rs.precommits.len() >= self.quorum && !rs.precommit_timeout_scheduled {
                rs.precommit_timeout_scheduled = true;
                out.push(TmOut::Schedule(Timeout {
                    kind: TimeoutKind::Precommit,
                    height: h,
                    round,
                }));
            }
            return;
        }
    }

    /// The block with identifier `id` among the proposals seen at the current height.
    pub fn proposal_block(&self, height: u64, id: &Hash) -> Option<Arc<Block>> {
        if height != self.height {
            return None;
        }
        self.rounds
            .values()
            .filter_map(|rs| rs.proposal.as_ref())
            .map(|p| &p.body.block)
            .find(|b| b.id() == *id)
            .cloned()
    }

    /// Whether a vote of `signer` is recorded for `(kind, round)` at the current height.
    pub fn has_vote_from(&self, kind: VoteKind, round: u32, signer: usize) -> bool {
        self.rounds.get(&round).is_some_and(|rs| match kind {
            VoteKind::Prevote => rs.prevotes.contains_key(&signer),
            VoteKind::Precommit => rs.precommits.contains_key(&signer),
        })
    }

    /// The value this validator is locked on, for tests.
    pub fn locked(&self) -> Option<(Hash, u32)> {
        self.locked.as_ref().map(|(b, r)| (b.id(), *r))
    }
}
