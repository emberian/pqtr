//! Release of slot keys on the shared consensus harness (`pqtr_bft`), the evidence against a
//! wrong share, and sealing to a slot with stock `libcrux-ml-kem` and `pqtr_core::body`.
//!
//! Each block carries one item, the outcome it realises for its height ([outcome_item]); the
//! slot it realises is `(chain, epoch, height, outcome)`. When a validator's node has decided a
//! height ([Releaser], `App::decided`) it records the release in its guard, if it has one, then
//! puts its share of the realised slot into its RATIFY of that height (`App::ratify`) and erases
//! its shares of the height's other outcomes. The RATIFY's signature, which consensus checks,
//! covers the share and the digest of the chain the RATIFY states; that digest does not include
//! the commit, so two honest nodes that hold different sets of 2f + 1 precommits for one block
//! release under one statement. Shares are read off the chain's record: the RATIFYs that blocks
//! h + 1 to h + `late` hold. A party and a judge read the same record.
//!
//! Consensus evidence (two votes of one round, two RATIFYs of one height, forks) is
//! `pqtr_bft::evidence`. What is here is [InvalidShareEvidence], over RATIFYs.
use crate::{
    GenError, Params,
    beacon::{BeaconValue, beacon_from_released_key},
    field::F,
    guard::{GuardError, ReleaseGuard},
    pool::{KeyPool, PoolPublicEntry},
    protocol::Adversary,
    release::{ReleaseError, Share, validate_dk_against_ek},
    sharing::{dot, interpolate, parties},
};
use libcrux_ml_kem::mlkem768 as kem;
use pqtr_bft::{
    chain::{Chain, Config},
    machine::Value,
    msg::{Block, Extension, Ratify},
    node::App,
    sim::{Members, Rng, Sim},
};
use pqtr_core::{Hash, Slot, body, merkle::Path, sha3_256, shake256, take};
use std::collections::{BTreeMap, BTreeSet};
use zeroize::Zeroizing;

/// The harness's instance of the chain `chain_id`.
pub fn instance(chain_id: u64) -> Hash {
    sha3_256(&[b"pqtr/mpc/v2/instance", &chain_id.to_le_bytes()])
}

/// The one item of a block: the outcome it realises.
pub fn outcome_item(outcome: u32) -> Vec<u8> {
    outcome.to_le_bytes().to_vec()
}

/// The outcome of a block with exactly one item of four bytes.
pub fn outcome(block: &Block) -> Option<u32> {
    match block.items() {
        [item] => Some(u32::from_le_bytes(item.as_slice().try_into().ok()?)),
        _ => None,
    }
}

/// The slot a decided block realises.
pub fn realised(chain_id: u64, epoch: u64, block: &Block) -> Option<Slot> {
    let h = block.header();
    (h.instance == instance(chain_id)).then_some(())?;
    Some(Slot {
        chain_id,
        epoch,
        round: h.height,
        outcome: outcome(block)?,
    })
}

const RELEASE_TAG: &[u8; 12] = b"pqtr/v3/rels";

/// The data of a RATIFY that releases a share of `slot`.
pub fn encode_release(slot: Slot, share: &Share) -> Vec<u8> {
    let mut out = RELEASE_TAG.to_vec();
    out.extend(slot.encode());
    out.extend(share.payload().iter());
    out
}

/// The slot and the share's bytes of a RATIFY's data, if it is a release.
pub fn decode_release(data: &[u8]) -> Option<(Slot, &[u8])> {
    let mut rest = data.strip_prefix(RELEASE_TAG)?;
    let slot = Slot::decode(&take::<{ Slot::LEN }>(&mut rest)?)?;
    Some((slot, rest))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VoteVerifyError {
    /// The RATIFY releases nothing.
    NotARelease,
    WrongSlot,
    /// A share of a slot of height h rides in the RATIFY of height h, after the decision.
    WrongHeight,
    BadSignature,
    MalformedShare(ReleaseError),
}

/// The RATIFY is its seat's, of this instance and of the epoch of its height.
pub fn sound(cfg: &Config, r: &Ratify) -> bool {
    cfg.epoch(r.height).is_some_and(|(epoch, _, roster)| {
        r.instance == cfg.instance && r.epoch == epoch && r.verify(roster)
    })
}

/// The share a RATIFY releases for `slot`. The signature is checked against `cfg`.
pub fn released_share(
    params: Params,
    cfg: &Config,
    r: &Ratify,
    slot: Slot,
) -> Result<Share, VoteVerifyError> {
    let (named, bytes) = decode_release(&r.ext.data).ok_or(VoteVerifyError::NotARelease)?;
    if named != slot {
        return Err(VoteVerifyError::WrongSlot);
    }
    if r.height != slot.round {
        return Err(VoteVerifyError::WrongHeight);
    }
    if !sound(cfg, r) {
        return Err(VoteVerifyError::BadSignature);
    }
    params
        .parse_share(r.seat as usize, bytes)
        .map_err(VoteVerifyError::MalformedShare)
}

/// Slashable proof that `accused` released a share inconsistent with the released key of an
/// authenticated pool entry `(slot, ek)` under `pool_root`.
///
/// Requires `params.evidence_min_witnesses()` (= `2f + 1`) distinct RATIFYs of the same height
/// and chain digest whose shares all lie on one sharing: blocks of the stored degree
/// `f + ell_s - 1` passing `KeyValid`, and rows of the randomness behind `z` of degree `f`. Among
/// `2f + 1` witnesses at least `f + 1` are honest. A block has `ell_s` slots that `KeyValid`
/// binds (`ek` determines `ŝ`, and `ell_s` divides 768, so there are no padding slots), and `f`
/// honest points with those are `degree + 1` points. A row of the randomness has no bound slot,
/// and `f + 1` honest points fix its polynomial of degree `f`. So the witness polynomials are the
/// true ones and an honest accused share always matches them.
#[derive(Clone, Debug)]
pub struct InvalidShareEvidence {
    pub pool_entry: PoolPublicEntry,
    pub entry_path: Path,
    pub pool_count: u32,
    pub accused: Ratify,
    pub witnesses: Vec<Ratify>,
}

impl InvalidShareEvidence {
    pub fn verify(&self, params: Params, pool_root: &Hash, cfg: &Config) -> Option<usize> {
        if self.witnesses.len() < params.evidence_min_witnesses() {
            return None;
        }
        if !KeyPool::verify_inclusion(
            pool_root,
            self.pool_count,
            &self.pool_entry,
            &self.entry_path,
        ) {
            return None;
        }
        let slot = self.pool_entry.slot;
        let accused = match released_share(params, cfg, &self.accused, slot) {
            Ok(share) => share,
            // A validly signed release of this slot whose bytes are not a share proves itself.
            Err(VoteVerifyError::MalformedShare(_)) => return Some(self.accused.seat as usize),
            Err(_) => return None,
        };
        let mut seen = BTreeSet::new();
        let mut witness_shares = Vec::with_capacity(self.witnesses.len());
        for w in &self.witnesses {
            if w.digest != self.accused.digest {
                return None;
            }
            let sh = released_share(params, cfg, w, slot).ok()?;
            if !seen.insert(sh.index()) {
                return None;
            }
            witness_shares.push(sh);
        }
        // All witness shares must lie on ONE clean sharing whose key passes `KeyValid`.
        let rep = params
            .release_attributed(&self.pool_entry.ek, &witness_shares)
            .ok()?;
        if rep.agreeing != witness_shares.len() {
            return None;
        }
        if validate_dk_against_ek(&self.pool_entry.ek, &rep.dk).is_err() {
            return None;
        }
        // Interpolate the witness polynomials at the accused point and compare every block and
        // every row of the randomness (all of degree at most `degree()`).
        let all_xs = parties(params.n);
        let base_xs: Vec<F> = witness_shares[..params.degree() + 1]
            .iter()
            .map(|s| all_xs[s.index()])
            .collect();
        let eval_weights = interpolate(&base_xs, &[all_xs[accused.index()]]);
        let mismatch = (0..params.share_len()).any(|r| {
            let ys: Vec<F> = witness_shares[..params.degree() + 1]
                .iter()
                .map(|s| s.fields()[r])
                .collect();
            accused.fields()[r] != dot(&eval_weights, &ys)
        });
        mismatch.then_some(accused.index())
    }
}

/// One validator's release state: its shares of a pool, the pool's public entries, and what it
/// has read off the record.
pub struct Releaser {
    pub seat: usize,
    pub chain_id: u64,
    pub epoch: u64,
    pub params: Params,
    /// The outcome this validator puts in blocks it makes.
    pub outcome: u32,
    pub shares: BTreeMap<Slot, Share>,
    pub entries: BTreeMap<Slot, (PoolPublicEntry, Path)>,
    pub pool_root: Hash,
    pub pool_count: u32,
    /// With a guard, a release is on disk before the RATIFY that carries it is signed.
    pub guard: Option<ReleaseGuard>,
    /// Releases the guard refused.
    pub refused: Vec<(Slot, GuardError)>,
    /// Keys opened from the RATIFYs on record.
    pub keys: BTreeMap<Slot, Zeroizing<[u8; 2400]>>,
    /// Validators whose recorded shares disagree with an opened key.
    pub bad: BTreeMap<Slot, Vec<usize>>,
    pub evidence: Vec<InvalidShareEvidence>,
    due: Option<(Slot, Share)>,
    /// RATIFYs on record that release a slot not open yet, by seat.
    read: BTreeMap<Slot, BTreeMap<u32, Ratify>>,
    /// For an open slot, the recorded RATIFYs whose shares lie on the key: a share of the slot
    /// recorded later is judged against them.
    witnesses: BTreeMap<Slot, Vec<Ratify>>,
}

impl Releaser {
    /// Validator `seat`'s view of `pool`: its shares of every live slot and the public entries.
    pub fn new(seat: usize, chain_id: u64, epoch: u64, pool: &KeyPool) -> Self {
        let mut shares = BTreeMap::new();
        let mut entries = BTreeMap::new();
        let mut count = 0;
        for slot in pool.slots() {
            if let Some((entry, path, c)) = pool.inclusion_proof(slot) {
                entries.insert(slot, (entry, path));
                count = c;
            }
            if let Some(share) = pool.validator_share(slot, seat) {
                shares.insert(slot, share);
            }
        }
        Self {
            seat,
            chain_id,
            epoch,
            params: pool.params(),
            outcome: 0,
            shares,
            entries,
            pool_root: pool.root(),
            pool_count: count,
            guard: None,
            refused: vec![],
            keys: BTreeMap::new(),
            bad: BTreeMap::new(),
            evidence: vec![],
            due: None,
            read: BTreeMap::new(),
            witnesses: BTreeMap::new(),
        }
    }

    /// Whether this validator still holds its share of the slot.
    pub fn holds_share(&self, slot: &Slot) -> bool {
        self.shares.contains_key(slot)
    }

    /// A recorded RATIFY that releases a share of a slot its own chain realised at the RATIFY's
    /// height: held toward the slot's key, or, once the key is open, judged against the
    /// RATIFYs that opened it. Returns the slot if it is not open yet. The chain has checked
    /// the RATIFY's signature.
    fn read_ratify(&mut self, chain: &Chain, r: &Ratify) -> Option<Slot> {
        let (slot, _) = decode_release(&r.ext.data)?;
        let realised = chain
            .at(slot.round)
            .and_then(|d| realised(self.chain_id, self.epoch, &d.block));
        if !self.entries.contains_key(&slot)
            || r.height != slot.round
            || chain.digest(r.height) != Some(r.digest)
            || realised != Some(slot)
        {
            return None;
        }
        if let Some(witnesses) = self.witnesses.get(&slot) {
            if witnesses.iter().any(|w| w.seat == r.seat) {
                return None;
            }
            let (entry, path) = self.entries[&slot].clone();
            let ev = InvalidShareEvidence {
                pool_entry: entry,
                entry_path: path,
                pool_count: self.pool_count,
                accused: r.clone(),
                witnesses: witnesses.clone(),
            };
            let bad = self.bad.entry(slot).or_default();
            if !bad.contains(&(r.seat as usize))
                && ev.verify(self.params, &self.pool_root, chain.config()).is_some()
            {
                bad.push(r.seat as usize);
                bad.sort_unstable();
                self.evidence.push(ev);
            }
            return None;
        }
        let held = self.read.entry(slot).or_default();
        held.entry(r.seat).or_insert_with(|| r.clone());
        Some(slot)
    }

    /// Open a slot from the RATIFYs held for it, once a whole block's record has been read and
    /// there are enough: the key, the validators whose shares disagree with it and the evidence
    /// against each.
    fn open(&mut self, cfg: &Config, slot: Slot) {
        let Some(held) = self.read.get(&slot) else {
            return;
        };
        if held.len() < self.params.release_quorum() {
            return;
        }
        let (entry, path) = self.entries[&slot].clone();
        let mut clean = vec![];
        let mut shares = vec![];
        let mut malformed = vec![];
        for x in held.values() {
            match released_share(self.params, cfg, x, slot) {
                Ok(share) => {
                    shares.push(share);
                    clean.push(x.clone());
                }
                Err(_) => malformed.push(x.clone()),
            }
        }
        let Ok(report) = self.params.release_attributed(&entry.ek, &shares) else {
            return;
        };
        let accused: Vec<Ratify> = clean
            .iter()
            .filter(|x| report.bad_validators.contains(&(x.seat as usize)))
            .chain(&malformed)
            .cloned()
            .collect();
        let witnesses: Vec<Ratify> = clean
            .into_iter()
            .filter(|x| !report.bad_validators.contains(&(x.seat as usize)))
            .collect();
        if witnesses.len() >= self.params.evidence_min_witnesses() {
            for a in accused {
                let ev = InvalidShareEvidence {
                    pool_entry: entry.clone(),
                    entry_path: path.clone(),
                    pool_count: self.pool_count,
                    accused: a,
                    witnesses: witnesses.clone(),
                };
                if ev.verify(self.params, &self.pool_root, cfg).is_some() {
                    self.evidence.push(ev);
                }
            }
            self.witnesses.insert(slot, witnesses);
        }
        let mut bad = report.bad_validators.clone();
        bad.extend(malformed.iter().map(|x| x.seat as usize));
        bad.sort_unstable();
        self.bad.insert(slot, bad);
        self.keys.insert(slot, report.dk);
        self.read.remove(&slot);
    }
}

impl App for Releaser {
    fn items(&mut self, _: &Chain) -> Vec<Vec<u8>> {
        vec![outcome_item(self.outcome)]
    }

    fn valid(&self, _: &Chain, block: &Block) -> bool {
        outcome(block).is_some()
    }

    /// The validator has decided the chain's last block: the share of the slot it realises is
    /// due, once the guard has it on disk; the shares of the height's other outcomes are
    /// erased; the RATIFYs the block records are read.
    fn decided(&mut self, chain: &Chain) {
        let height = chain.height();
        let Some(d) = chain.at(height) else {
            return;
        };
        let block = d.block.clone();
        if let Some(slot) = realised(self.chain_id, self.epoch, &block)
            && let Some(share) = self.shares.remove(&slot)
        {
            let recorded = match &mut self.guard {
                Some(guard) => guard.admit(slot, &block.id()),
                None => Ok(()),
            };
            match recorded {
                Ok(()) => self.due = Some((slot, share)),
                Err(e) => self.refused.push((slot, e)),
            }
        }
        let (chain_id, epoch) = (self.chain_id, self.epoch);
        self.shares
            .retain(|s, _| !(s.chain_id == chain_id && s.epoch == epoch && s.round == height));
        // The whole record first: a key opened halfway through it would judge the rest one
        // by one, and a share that lies on no sharing with the first 2f + 1 could go unnamed.
        let mut touched = BTreeSet::new();
        for r in &block.record().ratifies {
            touched.extend(self.read_ratify(chain, r));
        }
        let cfg = chain.config().clone();
        for slot in touched {
            self.open(&cfg, slot);
        }
    }

    /// The due share, after the decision.
    fn ratify(&mut self, _: &Chain) -> Option<Extension> {
        let data = self
            .due
            .take()
            .map(|(slot, share)| encode_release(slot, &share))
            .unwrap_or_default();
        Some(Extension { root: None, data })
    }
}

/// Sender ciphertext encapsulated to a `Slot`'s ML-KEM-768 `ek` using stock `libcrux-ml-kem`
/// and one-time AEAD body encryption (`pqtr_core::body`).
#[derive(Clone, Debug)]
pub struct SealedSlotTx {
    pub slot: Slot,
    pub kem_ciphertext: [u8; 1088],
    pub sealed_body: Vec<u8>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SealTxError {
    InvalidPoolProof,
    InvalidPublicKey,
    AeadFailure,
}

impl SealedSlotTx {
    pub fn encapsulate_and_seal(
        pool_root: &Hash,
        pool_count: u32,
        entry: &PoolPublicEntry,
        entry_path: &Path,
        enc_randomness: [u8; 32],
        plaintext: &[u8],
    ) -> Result<Self, SealTxError> {
        if !KeyPool::verify_inclusion(pool_root, pool_count, entry, entry_path) {
            return Err(SealTxError::InvalidPoolProof);
        }
        let pk = kem::MlKem768PublicKey::from(entry.ek);
        if !kem::validate_public_key(&pk) {
            return Err(SealTxError::InvalidPublicKey);
        }
        let (ct, shared_secret) = kem::encapsulate(&pk, enc_randomness);
        let shared_secret = Zeroizing::new(shared_secret);
        let slot_bytes = entry.slot.encode();
        let mut aead_key = Zeroizing::new([0u8; 32]);
        shake256(
            &[b"pqtr/mpc/v1/slot-body-key", &slot_bytes, &*shared_secret],
            &mut *aead_key,
        );
        let sealed_body =
            body::seal(&aead_key, &slot_bytes, plaintext).map_err(|_| SealTxError::AeadFailure)?;
        let kem_ciphertext: [u8; 1088] = ct
            .as_ref()
            .try_into()
            .expect("ML-KEM-768 ciphertext is 1088 bytes");
        Ok(Self {
            slot: entry.slot,
            kem_ciphertext,
            sealed_body,
        })
    }

    pub fn decapsulate_and_open(&self, dk: &[u8; 2400]) -> Result<Vec<u8>, body::Error> {
        let sk = kem::MlKem768PrivateKey::from(*dk);
        let ct = kem::MlKem768Ciphertext::from(self.kem_ciphertext);
        if !kem::validate_private_key(&sk, &ct) {
            return Err(body::Error::Authentication);
        }
        let shared_secret = Zeroizing::new(kem::decapsulate(&sk, &ct));
        let slot_bytes = self.slot.encode();
        let mut aead_key = Zeroizing::new([0u8; 32]);
        shake256(
            &[b"pqtr/mpc/v1/slot-body-key", &slot_bytes, &*shared_secret],
            &mut *aead_key,
        );
        body::open(&aead_key, &slot_bytes, &self.sealed_body)
    }
}

/// Summary of finalizing one height in [Harness].
pub struct FinalizedRoundOutcome {
    pub winning_slot: Slot,
    pub finalized_block_hash: Hash,
    pub dk: Zeroizing<[u8; 2400]>,
    pub next_beacon: BeaconValue,
    pub bad_validators: Vec<usize>,
    pub fraud_proofs: Vec<InvalidShareEvidence>,
}

/// A pool generated ahead of time and a chain of `pqtr_bft` nodes, one per validator, whose
/// applications hold its shares. One process plays every validator; the network is
/// `pqtr_bft::sim`, synchronous from the start.
pub struct Harness {
    pub chain_id: u64,
    pub epoch: u64,
    pub pool: KeyPool,
    pub sim: Sim<Releaser>,
    pub latest_beacon: BeaconValue,
    rng: Rng,
    /// The nodes start on the first [Harness::finalize_outcome], after it has set the outcome
    /// they propose: a node that starts proposes at once.
    started: bool,
}

impl Harness {
    /// Slots `(round, outcome)` for every round of `rounds` and `outcomes_per_round` outcomes; a
    /// round is a height of the chain.
    pub fn new(
        chain_id: u64,
        epoch: u64,
        params: Params,
        initial_beacon: BeaconValue,
        rounds: &[u64],
        outcomes_per_round: u32,
        adv: &mut dyn Adversary,
    ) -> Result<Self, GenError> {
        let mut slot_list = Vec::with_capacity(rounds.len() * outcomes_per_round as usize);
        for &round in rounds {
            for outcome in 0..outcomes_per_round {
                slot_list.push(Slot {
                    chain_id,
                    epoch,
                    round,
                    outcome,
                });
            }
        }
        let pool = KeyPool::generate(params, initial_beacon, &slot_list, adv)?;
        let tag = sha3_256(&[
            b"pqtr/mpc/v2/harness-keys",
            &chain_id.to_le_bytes(),
            &epoch.to_le_bytes(),
        ]);
        let seed = u64::from_le_bytes(tag[..8].try_into().expect("8 bytes"));
        let members = Members::new(params.n, seed);
        let roster = members.equal().expect("n >= 1");
        let cfg = Config::new(instance(chain_id), roster);
        let sim = Sim::new(cfg.into(), members, |m| {
            Releaser::new(m, chain_id, epoch, &pool)
        })
        .expect("one roster");
        Ok(Self {
            chain_id,
            epoch,
            pool,
            sim,
            latest_beacon: initial_beacon,
            rng: Rng(seed),
            started: false,
        })
    }

    pub fn seal_to_slot(
        &self,
        slot: Slot,
        enc_randomness: [u8; 32],
        plaintext: &[u8],
    ) -> Result<SealedSlotTx, SealTxError> {
        let (entry, path, count) = self
            .pool
            .inclusion_proof(slot)
            .ok_or(SealTxError::InvalidPoolProof)?;
        SealedSlotTx::encapsulate_and_seal(
            &self.pool.root(),
            count,
            &entry,
            &path,
            enc_randomness,
            plaintext,
        )
    }

    /// Run the network until every honest node has decided `height`.
    pub fn run_until(&mut self, height: u64) {
        let done = |s: &Sim<Releaser>| s.honest().all(|(_, n)| n.chain().height() >= height);
        let time = self.sim.run(&mut self.rng, 3, 1 << 24, done);
        assert!(time.is_some(), "height {height} decided");
    }

    /// Decide height `round` with `winning_outcome`, and the next height, whose block records
    /// the RATIFYs that release the slot. The validators of `corrupt_share_senders` are taken
    /// over before the height (they stop voting) and release their shares shifted by the given
    /// amount, under their own signatures. Returns what honest node `observer` read.
    pub fn finalize_outcome(
        &mut self,
        round: u64,
        winning_outcome: u32,
        corrupt_share_senders: &[(usize, F)],
    ) -> Result<FinalizedRoundOutcome, ReleaseError> {
        let slot = Slot {
            chain_id: self.chain_id,
            epoch: self.epoch,
            round,
            outcome: winning_outcome,
        };
        let (entry, _, _) = self
            .pool
            .inclusion_proof(slot)
            .ok_or(ReleaseError::InvalidKey)?;
        if self.sim.honest().any(|(_, n)| n.chain().height() >= round) {
            return Err(ReleaseError::Insufficient);
        }
        let mut loot = vec![];
        for &(m, delta) in corrupt_share_senders {
            if let Some(node) = self.sim.corrupt(m) {
                loot.push((m, delta, node.app.shares.get(&slot).cloned()));
            }
        }
        for node in self.sim.nodes.iter_mut().flatten() {
            node.app.outcome = winning_outcome;
        }
        if !self.started {
            self.started = true;
            self.sim.start();
        }
        self.run_until(round);
        let (_, observer) = self.sim.honest().next().ok_or(ReleaseError::Insufficient)?;
        let chain = observer.chain().clone();
        let block = chain
            .at(round)
            .ok_or(ReleaseError::Insufficient)?
            .block
            .clone();
        if realised(self.chain_id, self.epoch, &block) != Some(slot) {
            return Err(ReleaseError::Insufficient);
        }
        let closing = chain.digest(0).ok_or(ReleaseError::Insufficient)?;
        let digest = chain.digest(round).ok_or(ReleaseError::Insufficient)?;
        for (m, delta, share) in loot {
            let Some(mut share) = share else { continue };
            for x in share.data.iter_mut() {
                *x = *x + delta;
            }
            let r = Ratify {
                instance: instance(self.chain_id),
                epoch: 0,
                height: round,
                closing,
                digest,
                seat: m as u32,
                ext: Extension {
                    root: None,
                    data: encode_release(slot, &share),
                },
                sig: Default::default(),
            };
            let msg = self.sim.sign_ratify(m, r);
            self.sim.inject(m, msg);
        }
        self.run_until(round + 1);
        let (_, observer) = self.sim.honest().next().ok_or(ReleaseError::Insufficient)?;
        let app = &observer.app;
        let dk = app
            .keys
            .get(&slot)
            .ok_or(ReleaseError::Insufficient)?
            .clone();
        let bad_validators = app.bad.get(&slot).cloned().unwrap_or_default();
        let fraud_proofs: Vec<InvalidShareEvidence> = app
            .evidence
            .iter()
            .filter(|e| e.pool_entry.slot == slot)
            .cloned()
            .collect();
        let next_beacon = beacon_from_released_key(slot, &entry.ek, &dk)?;
        self.latest_beacon = next_beacon;
        Ok(FinalizedRoundOutcome {
            winning_slot: slot,
            finalized_block_hash: block.id(),
            dk,
            next_beacon,
            bad_validators,
            fraud_proofs,
        })
    }
}
