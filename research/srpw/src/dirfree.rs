//! Row (ii) directory-free validator verification and non-empty batch indexing
//! (docs/horizon/01-mempool.md §3.3).
//!
//! Each validator commits to its admitted epoch pairs via a single 32-byte
//! Merkle root ([EpochTree::root]). Validators on the chain hold only those N
//! 32-byte roots (4 KiB total at N = 128) rather than the ~1 MB/slot pair
//! directory.
//!
//! Slots with zero encrypted transactions consume zero pairs and carry zero
//! bytes ([BatchTracker]). On a slot that carries at least one encrypted
//! transaction, batch index `b` is consumed:
//! * The t releasing validators publish `(z_i, z'_i)` ([FullRelease]) together
//!   with the Merkle path of `u_i` under `root_i` (zero column bytes); any
//!   validator recomputes `u_i = A^T z_i + z'_i (mod q)` directly without
//!   holding `(a_i, b_i)` and checks its leaf against `root_i`.
//! * Only the `<= N - t` silent validators require a Merkle column opening
//!   ([SilentColumn]) of `u_j = a_j + c_j b_j` (one column, half a pair)
//!   against `root_j`.
use crate::{
    Admitted, Error, Hash, Mode, Release, Setup, Vector,
    block::{Entry, Invalid, KeyPart, Opened},
    cipher::{BlockCtx, tape_len_for},
    read,
    ring::{D, Poly},
    vectors,
    wire::{pack, unpack},
    xof,
};

/// Slot policy and block identity for Row (ii) verification and assembly.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SlotSpec {
    pub slot: u64,
    pub t: usize,
    pub mode: Mode,
    pub id: Hash,
}

const CHALLENGES: usize = 512;

/// 9-bit challenge index in `0..512` matching `ChallengeCode::challenge`.
pub fn challenge_index(setup: &Setup, id: &Hash, member: usize) -> usize {
    let (shift, sign) = setup.code.challenge(id, member);
    shift | if sign > 0 { 256 } else { 0 }
}

fn monomial_of(index: usize) -> (usize, i32) {
    (index & 0xff, if (index >> 8) & 1 == 1 { 1 } else { -1 })
}

fn combine_pair(a: &[Poly], b: &[Poly], shift: usize, sign: i32, q: i32) -> Vector {
    a.iter()
        .zip(b)
        .map(|(pa, pb)| {
            std::array::from_fn(|h| {
                let v = pb[(D + h - shift) % D] * sign;
                let signed = pa[h] + if h < shift { -v } else { v };
                signed.rem_euclid(q)
            })
        })
        .collect()
}

fn u_leaf(batch: usize, c_idx: usize, u_packed: &[u8]) -> Hash {
    read(&mut xof(&[
        b"srpw/1/dirfree/u-leaf",
        &(batch as u32).to_le_bytes(),
        &(c_idx as u16).to_le_bytes(),
        u_packed,
    ]))
}

fn tree_node(left: &Hash, right: &Hash) -> Hash {
    read(&mut xof(&[b"srpw/1/dirfree/node", left, right]))
}

fn empty_batch_leaf(batch: usize) -> Hash {
    read(&mut xof(&[
        b"srpw/1/dirfree/empty",
        &(batch as u32).to_le_bytes(),
    ]))
}

fn verify_merkle(mut hash: Hash, mut index: usize, path: &[Hash]) -> Hash {
    for sibling in path {
        hash = if index & 1 == 0 {
            tree_node(&hash, sibling)
        } else {
            tree_node(sibling, &hash)
        };
        index >>= 1;
    }
    hash
}

/// Depth of an [EpochTree] Merkle path for an epoch of `epoch_slots` batches.
pub fn epoch_tree_depth(epoch_slots: usize) -> Option<usize> {
    if epoch_slots == 0 {
        return None;
    }
    let batch_cap = epoch_slots.next_power_of_two();
    Some((CHALLENGES.trailing_zeros() + batch_cap.trailing_zeros()) as usize)
}

/// Verify a single [SilentColumn] opening against a member's 32-byte epoch root
/// at `(batch, id)` and return the authenticated public key vector `u_j`.
pub(crate) fn verify_silent_column(
    setup: &Setup,
    batch: usize,
    epoch_slots: usize,
    id: &Hash,
    root: &Hash,
    col: &SilentColumn,
) -> Result<Vector, DirFreeError> {
    let Some(depth) = epoch_tree_depth(epoch_slots) else {
        return Err(DirFreeError::Parameters);
    };
    let j = col.member;
    let col_bytes = setup.k * D * setup.bits / 8;
    if j >= setup.n || col.u_bytes.len() != col_bytes {
        return Err(DirFreeError::InvalidSilentColumn(j));
    }
    if batch >= epoch_slots {
        return Err(DirFreeError::BatchExhausted);
    }
    if col.path.len() != depth {
        return Err(DirFreeError::BadMerkleProof(j));
    }
    let u = vectors(unpack(&col.u_bytes, setup.bits), setup.k);
    if u.iter().flatten().any(|&v| v >= setup.ring.q) {
        return Err(DirFreeError::InvalidSilentColumn(j));
    }
    let c_idx = challenge_index(setup, id, j);
    let leaf = u_leaf(batch, c_idx, &col.u_bytes);
    let merkle_idx = (batch * CHALLENGES) + c_idx;
    if verify_merkle(leaf, merkle_idx, &col.path) != *root {
        return Err(DirFreeError::BadMerkleProof(j));
    }
    Ok(u)
}

/// A releasing validator's `(z_i, z'_i)` (no column bytes).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FullRelease {
    pub member: usize,
    pub z_bytes: Vec<u8>,
    pub z_err_bytes: Vec<u8>,
}

impl FullRelease {
    pub fn into_release(self) -> Release {
        Release {
            member: self.member,
            bytes: self.z_bytes,
        }
    }
    pub fn to_release(&self) -> Release {
        Release {
            member: self.member,
            bytes: self.z_bytes.clone(),
        }
    }
}

/// Authenticated `(z_i, z'_i)` with its Merkle path to the validator's 32-byte
/// epoch root (zero directory/column bytes).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthenticatedRelease {
    pub release: FullRelease,
    pub path: Vec<Hash>,
}

impl AuthenticatedRelease {
    pub fn wire_len(&self) -> usize {
        2 + self.release.z_bytes.len() + self.release.z_err_bytes.len() + 32 * self.path.len()
    }
}

/// Merkle column opening for a silent validator `j`: one combined column `u_j`
/// and its path to `root_j`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SilentColumn {
    pub member: usize,
    pub u_bytes: Vec<u8>,
    pub path: Vec<Hash>,
}

impl SilentColumn {
    pub fn wire_len(&self) -> usize {
        2 + self.u_bytes.len() + 32 * self.path.len()
    }
}

/// Per-validator epoch Merkle tree held in the DA layer / by builders and
/// senders; validators on chain need only the 32-byte [EpochTree::root].
pub struct EpochTree {
    member: usize,
    slots: usize,
    batch_cap: usize,
    bits: usize,
    q: i32,
    pairs: Vec<(Vector, Vector)>,
    /// Per batch `b < slots`: heap-ordered 512-leaf Merkle tree of `u(c)`.
    u_trees: Vec<Vec<Hash>>,
    /// Heap-ordered `batch_cap`-leaf outer Merkle tree over batches.
    batch_tree: Vec<Hash>,
}

impl EpochTree {
    pub fn new(setup: &Setup, admitted: &Admitted) -> Self {
        let slots = admitted.pairs.len();
        let batch_cap = slots.next_power_of_two();
        let bits = setup.bits;
        let q = setup.ring.q;
        let k = setup.k;
        let mut pairs = Vec::with_capacity(slots);
        let mut u_trees = Vec::with_capacity(slots);
        let mut batch_tree = vec![[0u8; 32]; 2 * batch_cap];

        for (b, raw) in admitted.pairs.iter().enumerate() {
            let mut vecs = vectors(unpack(raw, bits), 2 * k);
            let col_b = vecs.split_off(k);
            let col_a = vecs;
            let mut nodes = vec![[0u8; 32]; 2 * CHALLENGES];
            for c_idx in 0..CHALLENGES {
                let (shift, sign) = monomial_of(c_idx);
                let u = combine_pair(&col_a, &col_b, shift, sign, q);
                let packed = pack(u.into_iter().flatten(), bits);
                nodes[CHALLENGES + c_idx] = u_leaf(b, c_idx, &packed);
            }
            for idx in (1..CHALLENGES).rev() {
                nodes[idx] = tree_node(&nodes[2 * idx], &nodes[2 * idx + 1]);
            }
            batch_tree[batch_cap + b] = nodes[1];
            u_trees.push(nodes);
            pairs.push((col_a, col_b));
        }
        for b in slots..batch_cap {
            batch_tree[batch_cap + b] = empty_batch_leaf(b);
        }
        for idx in (1..batch_cap).rev() {
            batch_tree[idx] = tree_node(&batch_tree[2 * idx], &batch_tree[2 * idx + 1]);
        }
        Self {
            member: admitted.member,
            slots,
            batch_cap,
            bits,
            q,
            pairs,
            u_trees,
            batch_tree,
        }
    }

    /// The 32-byte per-validator epoch root held by directory-free validators.
    pub fn root(&self) -> Hash {
        self.batch_tree[1]
    }

    /// Whether this tree is the tree of `admitted` as far as batch `batch` is concerned:
    /// the same member, the same number of batches, and the same registered pair there.
    /// A caller that passes prebuilt trees beside registrations uses it so that a root
    /// can never vouch for a different registration's pair.
    pub(crate) fn built_from(&self, admitted: &Admitted, batch: usize) -> bool {
        self.member == admitted.member
            && self.slots == admitted.pairs.len()
            && batch < self.slots
            && {
                let (a, b) = &self.pairs[batch];
                pack(a.iter().chain(b).flatten().copied(), self.bits) == admitted.pairs[batch]
            }
    }

    fn path_for(&self, batch: usize, c_idx: usize) -> Vec<Hash> {
        let mut path = Vec::new();
        let u_nodes = &self.u_trees[batch];
        let mut i = CHALLENGES + c_idx;
        while i > 1 {
            path.push(u_nodes[i ^ 1]);
            i >>= 1;
        }
        let mut j = self.batch_cap + batch;
        while j > 1 {
            path.push(self.batch_tree[j ^ 1]);
            j >>= 1;
        }
        path
    }

    /// Attach the Merkle path for `(batch, id)` to a validator's `(z_i, z'_i)`
    /// release without including any column bytes.
    pub fn authenticate_release(
        &self,
        setup: &Setup,
        batch: usize,
        id: &Hash,
        release: FullRelease,
    ) -> Result<AuthenticatedRelease, Error> {
        if batch >= self.slots || release.member != self.member {
            return Err(Error::Parameters);
        }
        let c_idx = challenge_index(setup, id, self.member);
        Ok(AuthenticatedRelease {
            release,
            path: self.path_for(batch, c_idx),
        })
    }

    /// Produce the Merkle column opening for silent validator `self.member` at
    /// `(batch, id)`. Required ONLY for silent validators on non-empty slots.
    pub fn open_silent_column(
        &self,
        setup: &Setup,
        batch: usize,
        id: &Hash,
    ) -> Result<SilentColumn, Error> {
        if batch >= self.slots {
            return Err(Error::Parameters);
        }
        let c_idx = challenge_index(setup, id, self.member);
        let (shift, sign) = monomial_of(c_idx);
        let (col_a, col_b) = &self.pairs[batch];
        let u = combine_pair(col_a, col_b, shift, sign, self.q);
        Ok(SilentColumn {
            member: self.member,
            u_bytes: pack(u.into_iter().flatten(), self.bits),
            path: self.path_for(batch, c_idx),
        })
    }
}

/// What a block carries for Row (ii) directory-free verification:
/// `Empty` (0 bytes, 0 consumed pairs) when `cts` is empty, or `Active`
/// when at least one ticket was seen.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DirectoryFreeWitness {
    Empty,
    Active {
        batch: usize,
        /// At least `t` releasing validators' `(z_i, z'_i)` (0 column bytes).
        releases: Vec<AuthenticatedRelease>,
        /// Merkle column openings ONLY for the `N - |releases|` silent validators.
        silent: Vec<SilentColumn>,
        /// The block's key part (compact tapes, plus at most 1 slot key-set on Void).
        part: KeyPart,
    },
}

impl DirectoryFreeWitness {
    /// Total witness bytes for Row (ii) (excluding the `KeyPart` tapes/key-set).
    pub fn directory_witness_bytes(&self) -> usize {
        match self {
            Self::Empty => 0,
            Self::Active {
                releases, silent, ..
            } => {
                releases
                    .iter()
                    .map(AuthenticatedRelease::wire_len)
                    .sum::<usize>()
                    + silent.iter().map(SilentColumn::wire_len).sum::<usize>()
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DirFreeError {
    Parameters,
    EmptyWitnessOnActiveSlot,
    ActiveWitnessOnEmptySlot,
    WrongBatch { expected: usize, got: usize },
    BatchExhausted,
    DuplicateMember(usize),
    MissingMember(usize),
    TooFewReleases,
    InvalidRelease(usize),
    InvalidSilentColumn(usize),
    BadMerkleProof(usize),
    KeyPart(Invalid),
}

/// Validator-side state in Row (ii): ONLY the 32-byte per-validator epoch roots
/// (`32 * N` bytes total, 0 directory bytes!) and the non-empty batch counter.
#[derive(Clone, Debug)]
pub struct BatchTracker {
    roots: Vec<Hash>,
    slots: usize,
    batch_cap: usize,
    depth: usize,
    next_batch: usize,
}

impl BatchTracker {
    pub fn new(roots: Vec<Hash>, epoch_slots: usize) -> Result<Self, DirFreeError> {
        if roots.is_empty() || epoch_slots == 0 {
            return Err(DirFreeError::Parameters);
        }
        let batch_cap = epoch_slots.next_power_of_two();
        let depth = (CHALLENGES.trailing_zeros() + batch_cap.trailing_zeros()) as usize;
        Ok(Self {
            roots,
            slots: epoch_slots,
            batch_cap,
            depth,
            next_batch: 0,
        })
    }

    /// Bytes of directory state held by the validator: `32 * N` bytes.
    pub fn state_bytes(&self) -> usize {
        32 * self.roots.len()
    }

    /// Number of pairs consumed so far (increments ONLY on non-empty slots).
    pub fn consumed_batches(&self) -> usize {
        self.next_batch
    }

    /// Spend the next batch without verifying anything for it: its tickets were voided
    /// at consensus, and members elsewhere may have released its pair already.
    pub fn skip_batch(&mut self) -> Result<(), DirFreeError> {
        if self.next_batch >= self.slots {
            return Err(DirFreeError::BatchExhausted);
        }
        self.next_batch += 1;
        Ok(())
    }

    /// Verify a slot's `DirectoryFreeWitness` and `KeyPart` without holding any
    /// pair directory, advancing `next_batch` if and only if `!cts.is_empty()`.
    pub fn verify_slot(
        &mut self,
        setup: &Setup,
        spec: &SlotSpec,
        cts: &[(u32, &[u8])],
        witness: &DirectoryFreeWitness,
    ) -> Result<Opened, DirFreeError> {
        let n = self.roots.len();
        if n != setup.n || spec.t > n || spec.t < 16 / spec.mode.width() {
            return Err(DirFreeError::Parameters);
        }
        if cts.is_empty() {
            return match witness {
                DirectoryFreeWitness::Empty => Ok(vec![]),
                DirectoryFreeWitness::Active { .. } => Err(DirFreeError::ActiveWitnessOnEmptySlot),
            };
        }
        let DirectoryFreeWitness::Active {
            batch,
            releases,
            silent,
            part,
        } = witness
        else {
            return Err(DirFreeError::EmptyWitnessOnActiveSlot);
        };
        if *batch != self.next_batch {
            return Err(DirFreeError::WrongBatch {
                expected: self.next_batch,
                got: *batch,
            });
        }
        if *batch >= self.slots {
            return Err(DirFreeError::BatchExhausted);
        }
        if releases.len() < spec.t {
            return Err(DirFreeError::TooFewReleases);
        }

        let mut u_keys: Vec<Option<Vector>> = vec![None; n];
        let mut verified_z: Vec<(usize, Vector)> = Vec::with_capacity(releases.len());
        let rel_bytes = setup.k * D * 4 / 8;

        // 1. Recompute u_i = A^T z_i + z'_i (mod q) directly for releasing validators!
        for auth in releases {
            let i = auth.release.member;
            if i >= n
                || auth.release.z_bytes.len() != rel_bytes
                || auth.release.z_err_bytes.len() != rel_bytes
            {
                return Err(DirFreeError::InvalidRelease(i));
            }
            if u_keys[i].is_some() {
                return Err(DirFreeError::DuplicateMember(i));
            }
            if auth.path.len() != self.depth {
                return Err(DirFreeError::BadMerkleProof(i));
            }
            let z = vectors(unpack(&auth.release.z_bytes, 4).map(|v| v - 4), setup.k);
            let z_err = vectors(unpack(&auth.release.z_err_bytes, 4).map(|v| v - 4), setup.k);
            if z.iter().flatten().any(|&v| v > 4) || z_err.iter().flatten().any(|&v| v > 4) {
                return Err(DirFreeError::InvalidRelease(i));
            }
            let u = setup.product_plus(&z, &z_err, true);
            let u_packed = pack(u.iter().flatten().copied(), setup.bits);
            let c_idx = challenge_index(setup, &spec.id, i);
            let leaf = u_leaf(*batch, c_idx, &u_packed);
            let merkle_idx = (*batch * CHALLENGES) + c_idx;
            if verify_merkle(leaf, merkle_idx, &auth.path) != self.roots[i] {
                return Err(DirFreeError::BadMerkleProof(i));
            }
            u_keys[i] = Some(u);
            verified_z.push((i, z));
        }

        // 2. Verify Merkle column openings ONLY for the remaining silent validators!
        for col in silent {
            let j = col.member;
            if j >= n {
                return Err(DirFreeError::InvalidSilentColumn(j));
            }
            if u_keys[j].is_some() {
                return Err(DirFreeError::DuplicateMember(j));
            }
            let u = verify_silent_column(setup, *batch, self.slots, &spec.id, &self.roots[j], col)?;
            u_keys[j] = Some(u);
        }

        let mut all_u = Vec::with_capacity(n);
        for (i, slot_u) in u_keys.into_iter().enumerate() {
            let Some(u) = slot_u else {
                return Err(DirFreeError::MissingMember(i));
            };
            all_u.push(u);
        }

        // 3. Check the KeyPart (Opened tapes + at most 1 slot key-set on Void) using
        // the recomputed/opened u_0..u_{N-1}, with zero directory held!
        let opened =
            check_key_part_with_u(setup, spec, &all_u, cts, part).map_err(DirFreeError::KeyPart)?;
        let _ = (self.batch_cap, verified_z);
        self.next_batch += 1;
        Ok(opened)
    }
}

pub(crate) fn check_release_against_u(
    setup: &Setup,
    u: &[Poly],
    r: &Release,
) -> Result<Vector, Error> {
    let i = r.member;
    if i >= setup.n || r.bytes.len() != setup.k * D * 4 / 8 {
        return Err(Error::InvalidRelease(i));
    }
    let z = vectors(unpack(&r.bytes, 4).map(|v| v - 4), setup.k);
    if z.iter().flatten().any(|&v| v > 4) {
        return Err(Error::InvalidRelease(i));
    }
    let az = setup.ring.apply(&setup.matrix, &z, true);
    if u.iter().flatten().zip(az.iter().flatten()).any(|(&a, &b)| {
        let d = (a - b).rem_euclid(setup.ring.q);
        d > 4 && d < setup.ring.q - 4
    }) {
        return Err(Error::InvalidRelease(i));
    }
    Ok(z)
}

fn check_key_part_with_u(
    setup: &Setup,
    spec: &SlotSpec,
    u_keys: &[Vector],
    cts: &[(u32, &[u8])],
    part: &KeyPart,
) -> Result<Opened, Invalid> {
    if part.entries.len() != cts.len()
        || part
            .entries
            .iter()
            .zip(cts)
            .any(|(e, (tk, _))| e.ticket() != *tk)
    {
        return Err(Invalid::Tickets);
    }
    let void = part.entries.iter().any(|e| matches!(e, Entry::Void { .. }));
    let combined_keys = match (&part.keys, void) {
        (None, true) => return Err(Invalid::VoidWithoutKeys),
        (Some(_), false) => return Err(Invalid::KeysWithoutVoid),
        (None, false) => None,
        (Some(keys), true) => {
            if keys.len() != spec.t {
                return Err(Invalid::KeyCount);
            }
            let mut seen = vec![false; setup.n];
            let mut checked = Vec::with_capacity(spec.t);
            for r in keys {
                if r.member >= setup.n {
                    return Err(Invalid::Keys(Error::InvalidRelease(r.member)));
                }
                let z =
                    check_release_against_u(setup, &u_keys[r.member], r).map_err(Invalid::Keys)?;
                if seen[r.member] {
                    return Err(Invalid::Keys(Error::Duplicate(r.member)));
                }
                seen[r.member] = true;
                checked.push((r.member, z));
            }
            Some(checked)
        }
    };
    let ctx = BlockCtx::new(setup, spec.slot, spec.t, spec.mode, spec.id, u_keys);
    let expected_tape_len = tape_len_for(spec.t, spec.mode);
    let mut out = Vec::with_capacity(cts.len());
    for (e, &(ticket, ct)) in part.entries.iter().zip(cts) {
        match e {
            Entry::Opened { tape, .. } => {
                if tape.len() != expected_tape_len {
                    return Err(Invalid::Opened(ticket));
                }
                let tx = ctx.reopen(ct, tape).map_err(|_| Invalid::Opened(ticket))?;
                out.push((ticket, Some(tx)));
            }
            Entry::Void { .. } => {
                let keys = combined_keys.as_ref().expect("a void has a key set");
                if ctx.open(keys, ct).is_ok() {
                    return Err(Invalid::NotVoid(ticket));
                }
                out.push((ticket, None));
            }
        }
    }
    Ok(out)
}

/// Builder helper: assemble a [DirectoryFreeWitness] for a slot from the DA
/// [EpochTree]s and the releases that arrived (at least `t` valid ones when
/// `cts` is non-empty; 0 releases and 0 bytes when `cts` is empty!).
pub fn build_directory_free_witness(
    setup: &Setup,
    trees: &[EpochTree],
    admitted: &[Admitted],
    batch: usize,
    spec: &SlotSpec,
    cts: &[(u32, &[u8])],
    full_releases: &[FullRelease],
) -> Result<DirectoryFreeWitness, Error> {
    if cts.is_empty() {
        return Ok(DirectoryFreeWitness::Empty);
    }
    if trees.len() != setup.n || admitted.len() != setup.n {
        return Err(Error::Parameters);
    }
    let pairs: Vec<&[u8]> = admitted
        .iter()
        .map(|a| {
            a.pairs
                .get(batch)
                .map(Vec::as_slice)
                .ok_or(Error::Parameters)
        })
        .collect::<Result<_, _>>()?;
    let committee = setup.committee_of_batch(spec.slot, &pairs, spec.t, spec.mode)?;

    let mut chosen_auth = Vec::with_capacity(spec.t);
    let mut chosen_short = Vec::with_capacity(spec.t);
    let mut is_releaser = vec![false; setup.n];
    for fr in full_releases {
        if chosen_auth.len() >= spec.t || fr.member >= setup.n || is_releaser[fr.member] {
            continue;
        }
        let short = fr.to_release();
        if committee.check(&spec.id, &short).is_ok() {
            // Also verify z_err matches u - A^T z so we never include a bad z_err.
            if fr.z_err_bytes.len() != setup.k * D * 4 / 8 {
                continue;
            }
            let z = vectors(unpack(&fr.z_bytes, 4).map(|v| v - 4), setup.k);
            let z_err = vectors(unpack(&fr.z_err_bytes, 4).map(|v| v - 4), setup.k);
            if z_err.iter().flatten().any(|&v| v > 4) {
                continue;
            }
            if setup.product_plus(&z, &z_err, true) != committee.public_key(fr.member, &spec.id) {
                continue;
            }
            let auth = trees[fr.member].authenticate_release(setup, batch, &spec.id, fr.clone())?;
            is_releaser[fr.member] = true;
            chosen_auth.push(auth);
            chosen_short.push(short);
        }
    }
    if chosen_auth.len() < spec.t {
        return Err(Error::TooFew);
    }
    let mut silent = Vec::with_capacity(setup.n - chosen_auth.len());
    for (j, &rel) in is_releaser.iter().enumerate() {
        if !rel {
            silent.push(trees[j].open_silent_column(setup, batch, &spec.id)?);
        }
    }
    let part = committee.key_part(&spec.id, cts, &chosen_short)?;
    Ok(DirectoryFreeWitness::Active {
        batch,
        releases: chosen_auth,
        silent,
        part,
    })
}
