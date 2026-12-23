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
use crate::{
    chain::{Chain, Etx, KeyPart, Seen, bounds, context, seen_valid},
    slot::{Reason, Refusal},
};
use pqtr_core::{
    Hash, sha3_256,
    sig::{self, SigningKey, VerifyKey},
};
use pqtr_sched::OneTimeKey;
use srpw::{
    Admitted, BatchTracker, DirFreeError, DirectoryFreeWitness, Epoch, EpochTree, FullRelease,
    Mode, Settled, Setup, SlotSpec, build_directory_free_witness, release_len, settle,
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
    Release(SignedRelease),
    Refuse(Refusal),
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

    fn refusal(&self, block: Hash, reason: Reason) -> Refusal {
        let digest = sha3_256(&[b"ef/refusal", &self.id.to_le_bytes(), &block, &[reason as u8]]);
        Refusal {
            member: self.id,
            block,
            reason,
            signature: self.signer.sign(b"ef/refusal", &digest),
        }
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
        if !view.chain.contains(view.head, block) {
            return Ok(SrpwAction::Refuse(self.refusal(block, Reason::NotCanonical)));
        }
        if view.chain.rejected.contains(&block) {
            return Ok(SrpwAction::Empty);
        }
        let Some(child) = view.chain.child_on(view.head, block) else {
            return Ok(SrpwAction::Wait);
        };
        if !view.confirmed.contains(&child) {
            return Ok(SrpwAction::Refuse(self.refusal(block, Reason::NotConfirmed)));
        }
        let c = view.chain.get(&child).expect("child exists");
        let seen = match &c.seen {
            Some(s) if s.block == block => s,
            _ => return Ok(SrpwAction::Refuse(self.refusal(block, Reason::BadSeen))),
        };
        let allowed = bounds(view.ptc_size, b.tickets.len(), view.votes);
        if !seen_valid(&seen.bits, &allowed) {
            return Ok(SrpwAction::Refuse(self.refusal(block, Reason::BadSeen)));
        }
        let included = seen.included();
        if included.is_empty() {
            // Non-empty batch indexing: 0 seen tickets -> 0 consumed pairs, 0 bytes!
            return Ok(SrpwAction::Empty);
        }
        for j in &included {
            let Some(etx) = view.etxs.get(j) else {
                return Ok(SrpwAction::Refuse(self.refusal(block, Reason::NoCell)));
            };
            if etx.block != block || etx.index != *j || !etx.valid(view.chain) {
                return Ok(SrpwAction::Refuse(self.refusal(block, Reason::NoCell)));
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
        let digest =
            SignedRelease::digest(self.id, self.position, b.slot, batch, &block, &release);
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
        let mut full = Vec::new();
        for sr in signed_releases {
            if sr.slot == b.slot
                && sr.batch == batch
                && sr.block == block
                && sr.position < self.verifiers.len()
                && self.verifiers[sr.position].0 == sr.member
                && sr.verify(&self.verifiers[sr.position].1)
            {
                full.push(sr.release.clone());
            }
        }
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
    pub fn new(
        roots: Vec<Hash>,
        epoch: Epoch,
        t: usize,
        mode: Mode,
    ) -> Result<Self, DirFreeError> {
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

    /// Verify `B[n+2]`'s Row (ii) payload without any directory and settle each
    /// seen ticket's prepaid key-set reservation.
    pub fn verify_and_settle(
        &mut self,
        setup: &Setup,
        chain: &Chain,
        seen: &Seen,
        etxs: &BTreeMap<u32, Etx>,
        witness: &DirectoryFreeWitness,
        gas_per_byte: u64,
    ) -> Result<(KeyPart, BTreeMap<u32, Settled>), VerifyBlockError> {
        let block = seen.block;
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
        let _ = release_len;
        Ok((
            KeyPart::Opened {
                block,
                transactions,
            },
            settled,
        ))
    }
}
