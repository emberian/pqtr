//! Construction S (`srpw`) binding for the encrypted mempool:
//! * Sum-of-3-ternaries mask + Ligero epoch registration proof (`srpw::Setup::admit`).
//! * Row (ii) directory-free validator verification (`ValidatorState`):
//!   validators on chain hold ONLY the 32-byte per-member epoch roots
//!   (`32 * N` bytes total, 0 directory bytes); empty slots carry 0 bytes
//!   and consume 0 registered pairs; on active slots, releasing validators
//!   emit `(z_i, z'_i)` so `u_i = A^T z_i + z'_i` is recomputed without the
//!   directory, and Merkle column openings are required ONLY for the `<= N - t`
//!   silent validators.
//! * Prepaid-gas 1-keyset-per-slot `Void` dispute rule: every ticket reserves
//!   gas for 1 slot key-set; in `B[n+2]`, valid tickets carry their compact
//!   tape (`32` B seed in `Mode::Rom48` or `2t` B in `Mode::Ramp`), malformed
//!   ciphertexts are marked `Void`, at most ONE slot key-set (`t` keys) is
//!   included regardless of how many tickets are malformed, its calldata gas
//!   is split equally across voided tickets' reservations, and every honest
//!   ticket receives a 100% refund.
//! * `Mode::RomCompact`: 10 bytes per member in the public ciphertext and a 32-byte tape
//!   in `B[n+2]`; at `N = 128` a ciphertext adds 3,536 bytes to its plaintext and the
//!   ticket's one-time signature 608 more.
//! * A validator that holds the directory ([DirectoryValidator]) reads `B[n+2]` as a
//!   statement of verdicts with a [srpw::VoidProof]: nothing when no full-length ticket
//!   is void, else the shorter of one key set and a succinct proof, within the bytes
//!   every ticket reserved.
//! * The chain rules of [crate::srpw_rules]: the bitfield must come in the next slot or
//!   the tickets are void and refunded; after a rejected payload the next one executes
//!   every due batch, oldest first, before ordinary transactions; a refusal counts only
//!   in a block built on the block it was made at.
use crate::{
    chain::{Chain, Etx, KeyPart, Seen, bounds, context, seen_valid},
    slot::Reason,
    srpw_rules::{
        BoundRefusal, Ledger, OrderError, Payload, Step, Succession, check_order, succession,
    },
};
use pqtr_core::{
    Hash, sha3_256,
    sig::{self, SigningKey, VerifyKey},
};
use pqtr_sched::OneTimeKey;
use srpw::{
    Admitted, BatchTracker, BlockSpec, BlockStatement, DirFreeError, DirectoryFreeWitness, Entry,
    Epoch, EpochTree, FullRelease, Mode, ProofPolicy, Settled, Setup, SlotSpec, SuccinctError,
    TicketVerdict, VoidProof, build_directory_free_witness, ct_digest, settle,
};
use std::collections::{BTreeMap, BTreeSet};

const REL_TAG: &[u8] = b"ef/v1/srpw-release";
const PAYLOAD_BIND: &[u8] = b"ef/v1/srpw-payload";

/// Durable record of consumed non-empty batches and answered slots so a
/// restarted member never releases a pair twice.
#[derive(Clone, Default)]
pub struct MemberDisk {
    consumed_batches: BTreeSet<usize>,
    answered_slots: BTreeSet<u64>,
    pub writes: usize,
}

/// One member of the Construction S release committee.
pub struct Member {
    pub id: u32,
    pub position: usize,
    epoch: Epoch,
    signer: SigningKey,
    pub verify: VerifyKey,
    secrets: BTreeMap<usize, srpw::Secret>,
    answered_slots: BTreeSet<u64>,
    disk: MemberDisk,
}

/// A member's signed `(z_i, z'_i)` release for `(slot, batch, block)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedRelease {
    pub member: u32,
    pub position: usize,
    pub slot: u64,
    pub batch: usize,
    pub block: Hash,
    pub release: FullRelease,
    pub signature: Vec<u8>,
}

impl SignedRelease {
    fn digest(
        member: u32,
        position: usize,
        slot: u64,
        batch: usize,
        block: &Hash,
        release: &FullRelease,
    ) -> Hash {
        sha3_256(&[
            REL_TAG,
            &member.to_le_bytes(),
            &(position as u32).to_le_bytes(),
            &slot.to_le_bytes(),
            &(batch as u32).to_le_bytes(),
            block,
            &sha3_256(&[&release.z_bytes]),
            &sha3_256(&[&release.z_err_bytes]),
        ])
    }

    pub fn verify(&self, key: &VerifyKey) -> bool {
        self.release.member == self.position
            && key.verify(
                REL_TAG,
                &Self::digest(
                    self.member,
                    self.position,
                    self.slot,
                    self.batch,
                    &self.block,
                    &self.release,
                ),
                &self.signature,
            )
    }
}

/// What a member sees when deciding on `block` at non-empty batch index `batch`.
pub struct SrpwView<'a> {
    pub chain: &'a Chain,
    pub head: Hash,
    pub confirmed: &'a BTreeSet<Hash>,
    pub ptc_size: usize,
    pub votes: &'a [Vec<bool>],
    pub etxs: &'a BTreeMap<u32, Etx>,
    /// Current non-empty batch counter on the member's chain prior to `block`.
    pub next_batch: usize,
}

#[derive(Debug)]
pub enum SrpwAction {
    Wait,
    /// Empty slot (0 seen tickets) or rejected payload: 0 bytes, 0 consumed pairs.
    Empty,
    /// The block that follows on this member's chain is confirmed and skipped a slot:
    /// the tickets are void and refunded, and the member has erased the batch's secret
    /// without releasing anything.
    VoidRefunded,
    Release(SignedRelease),
    Refuse(BoundRefusal),
}

impl Member {
    /// Independently generate and prove one epoch of slot pairs (`Setup::register`).
    pub fn register(
        setup: &Setup,
        id: u32,
        position: usize,
        epoch: Epoch,
    ) -> Result<(Self, srpw::Registration), srpw::Error> {
        let (reg, list) = setup.register(&epoch, position)?;
        let mut seed = [0u8; 32];
        getrandom::fill(&mut seed).map_err(|_| srpw::Error::Entropy)?;
        let (verify, signer) = sig::keygen(&seed);
        let secrets = list.into_iter().enumerate().collect();
        Ok((
            Self {
                id,
                position,
                epoch,
                signer,
                verify,
                secrets,
                answered_slots: BTreeSet::new(),
                disk: MemberDisk::default(),
            },
            reg,
        ))
    }

    pub fn holds_batch(&self, batch: usize) -> bool {
        self.secrets.contains_key(&batch)
    }

    pub fn writes(&self) -> usize {
        self.disk.writes
    }

    /// Simulate crash-restart: purge any batch whose consumption was persisted.
    pub fn restart(&mut self) {
        for b in &self.disk.consumed_batches {
            self.secrets.remove(b);
        }
        self.answered_slots = self.disk.answered_slots.clone();
    }

    /// What a corrupt member can leak for `batch` under any chosen `block` hash.
    pub fn leak_for_block(&mut self, batch: usize, block: &Hash) -> Option<FullRelease> {
        self.secrets
            .remove(&batch)
            .map(|sk| sk.release_with_error(block))
    }

    /// A refusal of `block` as of `head`: it counts only in a block built on `head`.
    fn refusal(&self, block: Hash, head: Hash, reason: Reason) -> BoundRefusal {
        BoundRefusal::sign(self.id, block, head, reason, &self.signer)
    }

    /// Act on `block`. Empty slots (`seen.included().is_empty()`) consume zero
    /// pairs and emit zero bytes!
    pub fn act(&mut self, view: &SrpwView, block: Hash) -> Result<SrpwAction, srpw::Error> {
        let Some(b) = view.chain.get(&block) else {
            return Ok(SrpwAction::Wait);
        };
        if b.slot < self.epoch.first_slot
            || b.slot >= self.epoch.first_slot + self.epoch.slots as u64
        {
            return Err(srpw::Error::Parameters);
        }
        let head = view.head;
        if !view.chain.contains(head, block) {
            return Ok(SrpwAction::Refuse(self.refusal(
                block,
                head,
                Reason::NotCanonical,
            )));
        }
        if view.chain.rejected.contains(&block) {
            return Ok(SrpwAction::Empty);
        }
        let child = match succession(view.chain, head, block) {
            None | Some(Succession::Pending) => return Ok(SrpwAction::Wait),
            Some(Succession::Adjacent { child }) | Some(Succession::VoidRefunded { child }) => {
                child
            }
        };
        if !view.confirmed.contains(&child) {
            return Ok(SrpwAction::Refuse(self.refusal(
                block,
                head,
                Reason::NotConfirmed,
            )));
        }
        if succession(view.chain, head, block) == Some(Succession::VoidRefunded { child }) {
            // The bitfield did not come in the next slot. On another fork it may have,
            // and members there may have released for this block, so the pair of this
            // batch is never used for a later block: erase it, durably, release nothing.
            if !b.tickets.is_empty() && self.secrets.remove(&view.next_batch).is_some() {
                self.disk.consumed_batches.insert(view.next_batch);
                self.disk.writes += 1;
            }
            return Ok(SrpwAction::VoidRefunded);
        }
        let c = view.chain.get(&child).expect("child exists");
        let seen = match &c.seen {
            Some(s) if s.block == block => s,
            _ => {
                return Ok(SrpwAction::Refuse(self.refusal(
                    block,
                    head,
                    Reason::BadSeen,
                )));
            }
        };
        let allowed = bounds(view.ptc_size, b.tickets.len(), view.votes);
        if !seen_valid(&seen.bits, &allowed) {
            return Ok(SrpwAction::Refuse(self.refusal(
                block,
                head,
                Reason::BadSeen,
            )));
        }
        let included = seen.included();
        if included.is_empty() {
            // Non-empty batch indexing: 0 seen tickets -> 0 consumed pairs, 0 bytes!
            return Ok(SrpwAction::Empty);
        }
        for j in &included {
            let Some(etx) = view.etxs.get(j) else {
                return Ok(SrpwAction::Refuse(self.refusal(
                    block,
                    head,
                    Reason::NoCell,
                )));
            };
            if etx.block != block || etx.index != *j || !etx.valid(view.chain) {
                return Ok(SrpwAction::Refuse(self.refusal(
                    block,
                    head,
                    Reason::NoCell,
                )));
            }
        }
        if self.answered_slots.contains(&b.slot) {
            return Err(srpw::Error::Duplicate(self.position));
        }
        let batch = view.next_batch;
        let Some(sk) = self.secrets.remove(&batch) else {
            return Err(srpw::Error::Parameters);
        };
        // Persist erasure BEFORE emitting the release.
        self.answered_slots.insert(b.slot);
        self.disk.consumed_batches.insert(batch);
        self.disk.answered_slots.insert(b.slot);
        self.disk.writes += 1;

        let release = sk.release_with_error(&block);
        let digest = SignedRelease::digest(self.id, self.position, b.slot, batch, &block, &release);
        let signature = self.signer.sign(REL_TAG, &digest);
        Ok(SrpwAction::Release(SignedRelease {
            member: self.id,
            position: self.position,
            slot: b.slot,
            batch,
            block,
            release,
            signature,
        }))
    }
}

/// Frame plaintext with its `(block, ticket_index, ticket_id)` context inside
/// the AEAD payload so a ciphertext for one ticket cannot be moved to another.
fn bind_plaintext(ctx: &Hash, plaintext: &[u8]) -> Vec<u8> {
    let tag = sha3_256(&[PAYLOAD_BIND, ctx]);
    let mut out = Vec::with_capacity(32 + plaintext.len());
    out.extend_from_slice(&tag);
    out.extend_from_slice(plaintext);
    out
}

fn unbind_plaintext(ctx: &Hash, raw: &[u8]) -> Option<Vec<u8>> {
    if raw.len() < 32 {
        return None;
    }
    let expected = sha3_256(&[PAYLOAD_BIND, ctx]);
    (&raw[..32] == expected.as_slice()).then(|| raw[32..].to_vec())
}

/// Public DA directory held by senders and builders (NOT by Row (ii) validators!).
pub struct Directory {
    pub epoch: Epoch,
    pub t: usize,
    pub mode: Mode,
    admitted: Vec<Admitted>,
    trees: Vec<EpochTree>,
    verifiers: Vec<(u32, VerifyKey)>,
}

impl Directory {
    /// Admit every member's Ligero registration proof and compute its 32-byte
    /// epoch root.
    pub fn admit_all(
        setup: &Setup,
        epoch: Epoch,
        t: usize,
        mode: Mode,
        registrations: Vec<(u32, VerifyKey, srpw::Registration)>,
    ) -> Result<Self, srpw::Error> {
        let mut admitted = Vec::with_capacity(registrations.len());
        let mut trees = Vec::with_capacity(registrations.len());
        let mut verifiers = Vec::with_capacity(registrations.len());
        for (pos, (id, vk, reg)) in registrations.into_iter().enumerate() {
            let adm = setup.admit(&epoch, pos, &reg)?;
            trees.push(EpochTree::new(setup, &adm));
            admitted.push(adm);
            verifiers.push((id, vk));
        }
        Ok(Self {
            epoch,
            t,
            mode,
            admitted,
            trees,
            verifiers,
        })
    }

    /// The compact 32-byte per-validator epoch roots (`32 * N` bytes total) for
    /// initializing Row (ii) directory-free validators.
    pub fn validator_state(&self) -> Result<ValidatorState, DirFreeError> {
        let roots = self.trees.iter().map(EpochTree::root).collect();
        ValidatorState::new(roots, self.epoch, self.t, self.mode)
    }

    /// Gas reserved by each ticket at inclusion in `B[n]` to cover 1 slot key-set.
    pub fn key_set_reservation(
        &self,
        setup: &Setup,
        slot: u64,
        batch: usize,
        gas_per_byte: u64,
    ) -> Result<u64, srpw::Error> {
        let c = setup.committee_for_batch(slot, batch, &self.admitted, self.t, self.mode)?;
        Ok(c.key_set_reservation(gas_per_byte))
    }

    /// Sender encryption: seal `plaintext` to `(block, batch)` at ticket `index`
    /// and sign the resulting `Etx` with the ticket's one-time spending key.
    pub fn seal_etx(
        &self,
        setup: &Setup,
        chain: &Chain,
        target: (Hash, usize),
        index: u32,
        ticket_key: OneTimeKey,
        plaintext: &[u8],
    ) -> Result<Etx, srpw::Error> {
        let (block, batch) = target;
        let b = chain.get(&block).ok_or(srpw::Error::Parameters)?;
        let ticket = b
            .tickets
            .get(index as usize)
            .ok_or(srpw::Error::Parameters)?;
        let c = setup.committee_for_batch(b.slot, batch, &self.admitted, self.t, self.mode)?;
        let ctx = context(&block, index, &ticket.id());
        let ct = c.encrypt(&block, &bind_plaintext(&ctx, plaintext))?;
        Ok(Etx::new(block, index, ticket, ticket_key, ct))
    }

    /// Builder assembly for `B[n+2]`: verify signed `(z_i, z'_i)` releases,
    /// open silent columns ONLY for the `<= N - t` silent validators (or 0 bytes
    /// on an empty slot), and construct the `KeyPart` with at most ONE slot key-set.
    pub fn build_payload(
        &self,
        setup: &Setup,
        chain: &Chain,
        seen: &Seen,
        batch: usize,
        etxs: &BTreeMap<u32, Etx>,
        signed_releases: &[SignedRelease],
    ) -> Result<DirectoryFreeWitness, srpw::Error> {
        let block = seen.block;
        let b = chain.get(&block).ok_or(srpw::Error::Parameters)?;
        let included = seen.included();
        if included.is_empty() {
            return Ok(DirectoryFreeWitness::Empty);
        }
        let mut cts_owned = Vec::with_capacity(included.len());
        for j in included {
            let etx = etxs.get(&j).ok_or(srpw::Error::Parameters)?;
            if etx.block != block || etx.index != j || !etx.valid(chain) {
                return Err(srpw::Error::Parameters);
            }
            cts_owned.push((j, etx.ciphertext.as_slice()));
        }
        let full = self.signed_for(b.slot, batch, &block, signed_releases);
        let spec = SlotSpec {
            slot: b.slot,
            t: self.t,
            mode: self.mode,
            id: block,
        };
        build_directory_free_witness(
            setup,
            &self.trees,
            &self.admitted,
            batch,
            &spec,
            &cts_owned,
            &full,
        )
    }

    /// The releases among `signed_releases` that their member signed for this slot,
    /// batch and block.
    fn signed_for(
        &self,
        slot: u64,
        batch: usize,
        block: &Hash,
        signed_releases: &[SignedRelease],
    ) -> Vec<FullRelease> {
        let mut full = Vec::new();
        for sr in signed_releases {
            if sr.slot == slot
                && sr.batch == batch
                && sr.block == *block
                && sr.position < self.verifiers.len()
                && self.verifiers[sr.position].0 == sr.member
                && sr.verify(&self.verifiers[sr.position].1)
            {
                full.push(sr.release.clone());
            }
        }
        full
    }

    /// The committee's members and their signature keys, in roster order.
    pub fn members(&self) -> &[(u32, VerifyKey)] {
        &self.verifiers
    }

    /// The seen tickets' ciphertexts in ticket order, each from a valid encrypted
    /// transaction for this block and index.
    fn seen_ciphertexts<'e>(
        chain: &Chain,
        seen: &Seen,
        etxs: &'e BTreeMap<u32, Etx>,
    ) -> Result<Vec<(u32, &'e [u8])>, u32> {
        let mut cts = Vec::new();
        for j in seen.included() {
            let etx = etxs.get(&j).ok_or(j)?;
            if etx.block != seen.block || etx.index != j || !etx.valid(chain) {
                return Err(j);
            }
            cts.push((j, etx.ciphertext.as_slice()));
        }
        Ok(cts)
    }

    /// Builder assembly for `B[n+2]` when validators hold the directory: the verdict of
    /// every seen ticket and, only if a full-length ticket is void, the justification
    /// `policy` selects. None when no ticket was seen.
    pub fn open_block(
        &self,
        setup: &Setup,
        chain: &Chain,
        seen: &Seen,
        batch: usize,
        etxs: &BTreeMap<u32, Etx>,
        signed_releases: &[SignedRelease],
        policy: ProofPolicy,
    ) -> Result<Option<SrpwOpening>, VerifyBlockError> {
        let block = seen.block;
        let b = chain.get(&block).ok_or(VerifyBlockError::Chain)?;
        let cts =
            Self::seen_ciphertexts(chain, seen, etxs).map_err(VerifyBlockError::InvalidEtx)?;
        if cts.is_empty() {
            return Ok(None);
        }
        let full = self.signed_for(b.slot, batch, &block, signed_releases);
        let spec = BlockSpec {
            epoch: self.epoch,
            batch_idx: batch,
            slot: b.slot,
            block_id: block,
            threshold: self.t,
            mode: self.mode,
        };
        let raw: Vec<&[u8]> = cts.iter().map(|(_, ct)| *ct).collect();
        let (statement, proof) = srpw::open_block(
            setup,
            &spec,
            &self.admitted,
            &self.trees,
            &raw,
            &full,
            policy,
        )
        .map_err(VerifyBlockError::Opening)?;
        Ok(Some(SrpwOpening { statement, proof }))
    }

    /// Helper for tests: check whether an adversary holding a subset of raw
    /// `FullRelease`s for `victim_block` can combine and decrypt `etx`.
    pub fn try_open_with_releases(
        &self,
        setup: &Setup,
        chain: &Chain,
        victim_block: Hash,
        batch: usize,
        etx: &Etx,
        held: &[FullRelease],
    ) -> Result<Vec<u8>, srpw::Error> {
        let b = chain.get(&victim_block).ok_or(srpw::Error::Parameters)?;
        let ticket = b
            .tickets
            .get(etx.index as usize)
            .ok_or(srpw::Error::Parameters)?;
        let c = setup.committee_for_batch(b.slot, batch, &self.admitted, self.t, self.mode)?;
        let valid: Vec<srpw::Release> = held
            .iter()
            .map(FullRelease::to_release)
            .filter(|r| c.check(&victim_block, r).is_ok())
            .collect();
        let combined = c.combine(&victim_block, &valid)?;
        let raw = combined.decrypt(&etx.ciphertext)?;
        let ctx = context(&victim_block, etx.index, &ticket.id());
        unbind_plaintext(&ctx, &raw).ok_or(srpw::Error::Ciphertext)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VerifyBlockError {
    Chain,
    InvalidEtx(u32),
    DirFree(DirFreeError),
    /// The bitfield is not the one in the block of the next slot on this chain: the
    /// tickets are void and refunded, and no opening of them is accepted.
    NotAdjacent,
    /// The opening's statement is not this block's: another epoch, batch, slot, block,
    /// threshold, root, mode or ticket count.
    Statement,
    Opening(SuccinctError),
    /// The key set or proof is longer than the bytes every ticket reserved.
    EvidenceOverCap {
        bytes: usize,
        cap: usize,
    },
    /// The payload's steps are not what its place on the chain requires.
    Order(OrderError),
    /// A batch of the payload has no opening, or one that opens other transactions.
    Batch(Hash),
}

/// The key part of `B[n+2]` for a validator that holds the directory: the verdict of
/// every seen ticket of one block and what justifies the void ones.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SrpwOpening {
    pub statement: BlockStatement,
    pub proof: VoidProof,
}

impl SrpwOpening {
    /// Bytes of the tapes and marks, one entry per seen ticket, beside the proof.
    pub fn verdict_bytes(&self) -> usize {
        self.statement
            .verdicts
            .iter()
            .map(|v| match v {
                TicketVerdict::Opened { tape, .. } => 1 + tape.len(),
                TicketVerdict::Void { .. } => 1,
            })
            .sum()
    }
}

/// The bitfield for `block` that stands on the chain ending at `head`: the one in the
/// block of the next slot.
fn adjacent_seen<'c>(
    chain: &'c Chain,
    head: Hash,
    block: Hash,
) -> Result<&'c Seen, VerifyBlockError> {
    match succession(chain, head, block) {
        Some(Succession::Adjacent { child }) => chain
            .get(&child)
            .and_then(|c| c.seen.as_ref())
            .filter(|s| s.block == block)
            .ok_or(VerifyBlockError::Chain),
        Some(Succession::VoidRefunded { .. }) => Err(VerifyBlockError::NotAdjacent),
        Some(Succession::Pending) | None => Err(VerifyBlockError::Chain),
    }
}

/// Every ticket of `block` void with its whole reservation returned, when the block that
/// follows it on the chain ending at `head` skipped a slot.
fn refund_all(
    chain: &Chain,
    head: Hash,
    block: Hash,
    reserved: u64,
) -> Result<BTreeMap<u32, Settled>, VerifyBlockError> {
    let b = chain.get(&block).ok_or(VerifyBlockError::Chain)?;
    match succession(chain, head, block) {
        Some(Succession::VoidRefunded { .. }) => Ok((0u32..)
            .zip(&b.tickets)
            .map(|(j, _)| {
                (
                    j,
                    Settled {
                        charged: 0,
                        refunded: reserved,
                    },
                )
            })
            .collect()),
        _ => Err(VerifyBlockError::Chain),
    }
}

/// Row (ii) directory-free validator state: holds ONLY `32 * N` bytes of
/// per-validator epoch roots (0 bytes of the pair directory!).
#[derive(Clone, Debug)]
pub struct ValidatorState {
    tracker: BatchTracker,
    t: usize,
    mode: Mode,
    release_bytes_each: usize,
}

impl ValidatorState {
    pub fn new(roots: Vec<Hash>, epoch: Epoch, t: usize, mode: Mode) -> Result<Self, DirFreeError> {
        Ok(Self {
            tracker: BatchTracker::new(roots, epoch.slots)?,
            t,
            mode,
            // 2-byte member index + 4-bit-packed rank-5 polynomial vector (640 B).
            release_bytes_each: 2 + srpw::RANK * 256 * 4 / 8,
        })
    }

    pub fn directory_bytes_held(&self) -> usize {
        0
    }

    pub fn root_bytes_held(&self) -> usize {
        self.tracker.state_bytes()
    }

    pub fn consumed_batches(&self) -> usize {
        self.tracker.consumed_batches()
    }

    pub fn reserved_gas_per_ticket(&self, gas_per_byte: u64) -> u64 {
        (2 + self.t * self.release_bytes_each) as u64 * gas_per_byte
    }

    /// The tickets of `block` are void on the chain ending at `head`, whose next block
    /// skipped a slot: every reservation is returned in full. A block with tickets
    /// spends its batch all the same, because members of another fork may have released
    /// for it.
    pub fn void_refund(
        &mut self,
        chain: &Chain,
        head: Hash,
        block: Hash,
        gas_per_byte: u64,
    ) -> Result<BTreeMap<u32, Settled>, VerifyBlockError> {
        let refunds = refund_all(
            chain,
            head,
            block,
            self.reserved_gas_per_ticket(gas_per_byte),
        )?;
        if !refunds.is_empty() {
            self.tracker
                .skip_batch()
                .map_err(VerifyBlockError::DirFree)?;
        }
        Ok(refunds)
    }

    /// Verify `B[n+2]`'s Row (ii) payload without any directory and settle each
    /// seen ticket's prepaid key-set reservation. `seen` must be the bitfield of the
    /// block of the next slot on the chain ending at `head`.
    pub fn verify_and_settle(
        &mut self,
        setup: &Setup,
        chain: &Chain,
        head: Hash,
        seen: &Seen,
        etxs: &BTreeMap<u32, Etx>,
        witness: &DirectoryFreeWitness,
        gas_per_byte: u64,
    ) -> Result<(KeyPart, BTreeMap<u32, Settled>), VerifyBlockError> {
        let block = seen.block;
        if adjacent_seen(chain, head, block)? != seen {
            return Err(VerifyBlockError::Chain);
        }
        let b = chain.get(&block).ok_or(VerifyBlockError::Chain)?;
        let included = seen.included();
        let mut cts = Vec::with_capacity(included.len());
        for &j in &included {
            let etx = etxs.get(&j).ok_or(VerifyBlockError::InvalidEtx(j))?;
            if etx.block != block || etx.index != j || !etx.valid(chain) {
                return Err(VerifyBlockError::InvalidEtx(j));
            }
            cts.push((j, etx.ciphertext.as_slice()));
        }
        let spec = SlotSpec {
            slot: b.slot,
            t: self.t,
            mode: self.mode,
            id: block,
        };
        let raw_opened = self
            .tracker
            .verify_slot(setup, &spec, &cts, witness)
            .map_err(VerifyBlockError::DirFree)?;
        if included.is_empty() {
            return Ok((KeyPart::None, BTreeMap::new()));
        }
        let DirectoryFreeWitness::Active { part, .. } = witness else {
            return Err(VerifyBlockError::Chain);
        };
        let reserved = (2 + self.t * setup.release_entry_len()) as u64 * gas_per_byte;
        let cost = if part.key_set_len() == 0 {
            0
        } else {
            (2 + part.key_set_len()) as u64 * gas_per_byte
        };
        let settled = settle(part, reserved, cost);

        let mut transactions = Vec::with_capacity(raw_opened.len());
        for (j, maybe_raw) in raw_opened {
            let ticket = &b.tickets[j as usize];
            let ctx = context(&block, j, &ticket.id());
            // A ciphertext whose outer srpw AEAD opened with wrong ticket-context
            // prefix is unexecutable (None), though its srpw tape was valid.
            let tx = maybe_raw.and_then(|raw| unbind_plaintext(&ctx, &raw));
            transactions.push((j, tx));
        }
        Ok((
            KeyPart::Opened {
                block,
                transactions,
            },
            settled,
        ))
    }
}

/// A validator that holds the directory (Row (i)): `B[n+2]` carries the verdict of every
/// seen ticket and a [VoidProof], and no release or column.
pub struct DirectoryValidator<'d> {
    dir: &'d Directory,
    next_batch: usize,
    evidence_cap: usize,
}

impl<'d> DirectoryValidator<'d> {
    /// Every ticket reserves the bytes of one key set, so a proof is accepted when it is
    /// no longer than that.
    pub fn new(dir: &'d Directory) -> Self {
        Self {
            dir,
            next_batch: 0,
            evidence_cap: 2 + dir.t * (2 + srpw::RANK * 256 * 4 / 8),
        }
    }

    /// Have every ticket reserve `bytes` instead: a chain that wants succinct proofs at a
    /// committee size where they are longer than the key set must have tickets pay for
    /// them.
    pub fn with_evidence_cap(mut self, bytes: usize) -> Self {
        self.evidence_cap = bytes;
        self
    }

    pub fn consumed_batches(&self) -> usize {
        self.next_batch
    }

    pub fn reserved_gas_per_ticket(&self, gas_per_byte: u64) -> u64 {
        self.evidence_cap as u64 * gas_per_byte
    }

    /// See [ValidatorState::void_refund].
    pub fn void_refund(
        &mut self,
        chain: &Chain,
        head: Hash,
        block: Hash,
        gas_per_byte: u64,
    ) -> Result<BTreeMap<u32, Settled>, VerifyBlockError> {
        let refunds = refund_all(
            chain,
            head,
            block,
            self.reserved_gas_per_ticket(gas_per_byte),
        )?;
        if !refunds.is_empty() {
            if self.next_batch >= self.dir.epoch.slots {
                return Err(VerifyBlockError::DirFree(DirFreeError::BatchExhausted));
            }
            self.next_batch += 1;
        }
        Ok(refunds)
    }

    /// Verify the opening of the seen tickets of one block and settle their
    /// reservations: the transactions in ticket order (None for a void ticket) and what
    /// each ticket is charged. `seen` must be the bitfield of the block of the next slot
    /// on the chain ending at `head`.
    #[allow(clippy::type_complexity)]
    pub fn verify_and_settle(
        &mut self,
        setup: &Setup,
        chain: &Chain,
        head: Hash,
        seen: &Seen,
        etxs: &BTreeMap<u32, Etx>,
        opening: Option<&SrpwOpening>,
        gas_per_byte: u64,
    ) -> Result<(Vec<(u32, Option<Vec<u8>>)>, BTreeMap<u32, Settled>), VerifyBlockError> {
        let block = seen.block;
        if adjacent_seen(chain, head, block)? != seen {
            return Err(VerifyBlockError::Chain);
        }
        let b = chain.get(&block).ok_or(VerifyBlockError::Chain)?;
        let cts =
            Directory::seen_ciphertexts(chain, seen, etxs).map_err(VerifyBlockError::InvalidEtx)?;
        let Some(opening) = opening else {
            return if cts.is_empty() {
                Ok((vec![], BTreeMap::new()))
            } else {
                Err(VerifyBlockError::Statement)
            };
        };
        let dir = self.dir;
        let st = &opening.statement;
        if cts.is_empty()
            || st.epoch != dir.epoch
            || st.batch_idx != self.next_batch
            || st.slot != b.slot
            || st.block_id != block
            || st.threshold != dir.t
            || st.verdicts.len() != cts.len()
            || !st.pins_mode(dir.mode)
            || st
                .verdicts
                .iter()
                .zip(&cts)
                .any(|(v, (_, ct))| v.ct_digest() != ct_digest(ct))
        {
            return Err(VerifyBlockError::Statement);
        }
        let bytes = opening.proof.wire_len();
        if bytes > self.evidence_cap {
            return Err(VerifyBlockError::EvidenceOverCap {
                bytes,
                cap: self.evidence_cap,
            });
        }
        let raw: Vec<&[u8]> = cts.iter().map(|(_, ct)| *ct).collect();
        let opened = srpw::verify_opening_with_admitted(
            setup,
            st,
            &dir.admitted,
            Some(&dir.trees),
            &raw,
            &opening.proof,
        )
        .map_err(VerifyBlockError::Opening)?;

        // The voided tickets share the bytes of the key set or proof; the rest are
        // refunded in full.
        let entries = cts
            .iter()
            .zip(&st.verdicts)
            .map(|(&(ticket, _), v)| match v {
                TicketVerdict::Opened { tape, .. } => Entry::Opened {
                    ticket,
                    tape: tape.clone(),
                },
                TicketVerdict::Void { .. } => Entry::Void { ticket },
            })
            .collect();
        let part = srpw::KeyPart {
            entries,
            keys: None,
        };
        let settled = settle(
            &part,
            self.reserved_gas_per_ticket(gas_per_byte),
            bytes as u64 * gas_per_byte,
        );
        let transactions = cts
            .iter()
            .zip(opened)
            .map(|(&(j, _), raw)| {
                let ctx = context(&block, j, &b.tickets[j as usize].id());
                (j, raw.and_then(|raw| unbind_plaintext(&ctx, &raw)))
            })
            .collect();
        self.next_batch += 1;
        Ok((transactions, settled))
    }

    /// Accept the execution payload of `block`: its steps are in the order its place on
    /// the chain requires ([check_order]), and every batch it executes is the verified
    /// opening of that ticket block's seen tickets. Returns each batch's settlement and
    /// records the payload. Nothing is recorded, and no batch is spent, on an error.
    pub fn accept_payload(
        &mut self,
        setup: &Setup,
        chain: &Chain,
        ledger: &mut Ledger,
        block: Hash,
        payload: &Payload,
        openings: &BTreeMap<Hash, SrpwOpening>,
        etxs: &BTreeMap<Hash, BTreeMap<u32, Etx>>,
        gas_per_byte: u64,
    ) -> Result<BTreeMap<Hash, BTreeMap<u32, Settled>>, VerifyBlockError> {
        let parent = chain.get(&block).ok_or(VerifyBlockError::Chain)?.parent;
        let executes = check_order(
            chain,
            ledger,
            parent,
            payload,
            self.dir.members(),
            self.dir.t,
        )
        .map_err(VerifyBlockError::Order)?;
        let before = self.next_batch;
        let mut settlements = BTreeMap::new();
        let no_etxs = BTreeMap::new();
        for ticket_block in executes {
            let result = (|| {
                let seen = adjacent_seen(chain, parent, ticket_block)?;
                let (transactions, settled) = self.verify_and_settle(
                    setup,
                    chain,
                    parent,
                    seen,
                    etxs.get(&ticket_block).unwrap_or(&no_etxs),
                    openings.get(&ticket_block),
                    gas_per_byte,
                )?;
                let claimed = payload.steps.iter().find_map(|s| match s {
                    Step::Batch {
                        block,
                        transactions,
                    } if *block == ticket_block => Some(transactions),
                    _ => None,
                });
                if claimed != Some(&transactions) {
                    return Err(VerifyBlockError::Batch(ticket_block));
                }
                Ok(settled)
            })();
            match result {
                Ok(settled) => {
                    settlements.insert(ticket_block, settled);
                }
                Err(e) => {
                    self.next_batch = before;
                    return Err(e);
                }
            }
        }
        ledger.record(block, payload.clone());
        Ok(settlements)
    }
}
