//! A second key layer that lets a slot-key share ride on the locked vote.
//!
//! A sender names a slot as (height, outcome). A share of that key may not
//! ride bare on a precommit: an honest validator can precommit different
//! values in different rounds of one height, and the precommits for a value
//! that loses, taken over all rounds, can come from every honest validator.
//! Within one round they cannot: honest non-nil precommits of a round are all
//! for the one value that had 2f+1 prevotes, and f+1 of them fix the decision.
//!
//! So the share is sealed once more, under a key that belongs to the round.
//! Each validator commits ahead of time to one seed per (height, round) and
//! puts that seed, opened against its commitment, in its non-nil precommit of
//! that round. A validator's sealing key for the round is shared at threshold
//! 2f+1 with seat m's share derived from seat m's seed, so the key appears
//! exactly when 2f+1 seats have released the seed of this round. Nothing here
//! depends on the value voted for: the binding to the value comes from the
//! vote rule, the binding to the round from the seed.
//!
//! Only hashes are used. The price is paid at setup: each validator hands
//! every other one, privately, the pad its seed will yield for that dealer in
//! every enumerated round. A dealer cannot check a pad it was handed, so its
//! layer carries a short tag per seat and an opener drops the shares whose
//! tags fail.
use crate::field::{Xof, add, inv, mul, reduce, sub};
use crate::params::{Q, Q_BITS, Seat};
use crate::ring::{pack_bits, packed_len};
use crate::shamir::Domain;
use pqtr_core::merkle::{Path, Tree};
use pqtr_core::{Hash, body, keccak};
use std::collections::BTreeMap;
use std::sync::Arc;
use zeroize::{Zeroize, Zeroizing};

/// Field elements per sealing key and per share of it: 13 elements of Z_q
/// carry more than 250 bits for every q above 2^19.3.
pub const LIMBS: usize = 13;
pub const TAG_LEN: usize = 8;
pub type Limbs = [u32; LIMBS];
type Seed = [u8; 32];

/// Public description of one epoch of round keys.
pub struct RoundSetup {
    pub chain_id: u64,
    pub epoch: u64,
    pub n: usize,
    pub f: usize,
    pub first_height: u64,
    pub heights: u32,
    /// Rounds of each height that have a round key. A later round has none
    /// and its votes carry no layer.
    pub rounds: u32,
    pub id: Hash,
    domain: Domain,
    /// Row 0: the Lagrange basis of the first 2f+1 seats at zero. Row k > 0:
    /// the same basis at the point of seat 2f+k.
    basis: Vec<u32>,
    #[cfg(test)]
    per_height: bool,
}

const PAD: &[u8] = b"pqtr/tske/v1/round-pad";

/// Seeds that reconstruct a sealing key: the commit quorum of 3f+1 seats.
/// With at most f corrupt seats, a key appears only if f+1 honest
/// validators sent the locked vote of its round.
fn threshold_of(f: usize) -> usize {
    2 * f + 1
}

/// Inverses of nonzero elements with one field inversion.
fn batch_inv(xs: &[u32]) -> Vec<u32> {
    let mut prefix = Vec::with_capacity(xs.len());
    let mut acc = 1;
    for &x in xs {
        prefix.push(acc);
        acc = mul(acc, x);
    }
    let mut tail = inv(acc);
    let mut out = vec![0; xs.len()];
    for i in (0..xs.len()).rev() {
        out[i] = mul(tail, prefix[i]);
        tail = mul(tail, xs[i]);
    }
    out
}

impl RoundSetup {
    pub fn new(
        chain_id: u64,
        epoch: u64,
        n: usize,
        first_height: u64,
        heights: u32,
        rounds: u32,
    ) -> Option<Self> {
        if !(4..=1 << 14).contains(&n) || heights == 0 || rounds == 0 {
            return None;
        }
        heights.checked_mul(rounds)?;
        let f = (n - 1) / 3;
        let t = threshold_of(f);
        let domain = Domain::new(n);
        let xs = &domain.points[..t];
        let weights = batch_inv(
            &(0..t)
                .map(|j| {
                    (0..t)
                        .filter(|&k| k != j)
                        .fold(1, |acc, k| mul(acc, sub(xs[j], xs[k])))
                })
                .collect::<Vec<_>>(),
        );
        let mut basis = Vec::with_capacity((n - t + 1) * t);
        for x in std::iter::once(0).chain(domain.points[t..].iter().copied()) {
            let diffs: Vec<u32> = xs.iter().map(|&xj| sub(x, xj)).collect();
            let all = diffs.iter().fold(1, |acc, &d| mul(acc, d));
            let inverse = batch_inv(&diffs);
            basis.extend((0..t).map(|j| mul(mul(all, weights[j]), inverse[j])));
        }
        let mut enc = vec![];
        enc.extend(chain_id.to_le_bytes());
        enc.extend(epoch.to_le_bytes());
        enc.extend((n as u32).to_le_bytes());
        enc.extend(first_height.to_le_bytes());
        enc.extend(heights.to_le_bytes());
        enc.extend(rounds.to_le_bytes());
        Some(Self {
            chain_id,
            epoch,
            n,
            f,
            first_height,
            heights,
            rounds,
            id: keccak(&[b"pqtr/tske/v1/round-setup", &enc]),
            domain,
            basis,
            #[cfg(test)]
            per_height: false,
        })
    }

    /// The broken variant the round binding exists to exclude: one seed per
    /// height, released with the precommit of any round.
    #[cfg(test)]
    pub(crate) fn round_free(mut self) -> Self {
        self.per_height = true;
        self
    }

    /// Seeds that reconstruct a sealing key.
    pub fn threshold(&self) -> usize {
        threshold_of(self.f)
    }

    pub fn count(&self) -> u32 {
        self.heights * self.rounds
    }

    /// Position of (height, round) in every validator's seed commitment.
    pub fn index(&self, height: u64, round: u32) -> Option<u32> {
        let h = height.checked_sub(self.first_height)?;
        #[cfg(test)]
        let round = if self.per_height { 0 } else { round };
        (h < self.heights as u64 && round < self.rounds).then(|| h as u32 * self.rounds + round)
    }

    fn leaf(&self, seat: Seat, index: u32, seed: &Seed) -> Hash {
        keccak(&[
            b"pqtr/tske/v1/round-seed",
            &self.id,
            &seat.to_le_bytes(),
            &index.to_le_bytes(),
            seed,
        ])
    }

    /// The share of `dealer`'s sealing key that `holder`'s seed stands for,
    /// before the dealer's correction. For a seed that has not been
    /// released.
    pub(crate) fn pad(&self, seed: &Seed, holder: Seat, dealer: Seat, index: u32) -> Limbs {
        self.pad_of(seed, holder, dealer, index, false)
    }

    /// [Self::pad] of a seed that a layer has released.
    fn released_pad(&self, seed: &Seed, holder: Seat, dealer: Seat, index: u32) -> Limbs {
        self.pad_of(seed, holder, dealer, index, true)
    }

    fn pad_of(&self, seed: &Seed, holder: Seat, dealer: Seat, index: u32, released: bool) -> Limbs {
        let (holder, dealer, index) = (
            holder.to_le_bytes(),
            dealer.to_le_bytes(),
            index.to_le_bytes(),
        );
        let parts: [&[u8]; 6] = [PAD, &self.id, seed, &holder, &dealer, &index];
        let mut x = match released {
            true => Xof::new(&parts),
            false => Xof::secret(&parts),
        };
        std::array::from_fn(|_| x.fq())
    }

    fn tag(
        &self,
        salt: &Hash,
        index: u32,
        dealer: Seat,
        holder: Seat,
        share: &Limbs,
    ) -> [u8; TAG_LEN] {
        let mut packed = Vec::with_capacity(packed_len(LIMBS, Q_BITS));
        pack_bits(share.iter().copied(), Q_BITS, &mut packed);
        let h = keccak(&[
            b"pqtr/tske/v1/round-tag",
            salt,
            &self.id,
            &index.to_le_bytes(),
            &dealer.to_le_bytes(),
            &holder.to_le_bytes(),
            &packed,
        ]);
        packed.zeroize();
        std::array::from_fn(|i| h[i])
    }

    fn sealing_key(&self, index: u32, dealer: Seat, secret: &Limbs) -> [u8; 32] {
        let mut packed = Vec::with_capacity(packed_len(LIMBS, Q_BITS));
        pack_bits(secret.iter().copied(), Q_BITS, &mut packed);
        let key = Xof::secret(&[
            b"pqtr/tske/v1/layer-key",
            &self.id,
            &index.to_le_bytes(),
            &dealer.to_le_bytes(),
            &packed,
        ])
        .bytes();
        packed.zeroize();
        key
    }
}

/// The tags of a layer are keyed by a value nobody but the dealer knows
/// before the layer is sent, so a holder cannot have prepared a wrong pad
/// that passes.
fn tag_salt(seed: &Seed) -> Hash {
    keccak(&[b"pqtr/tske/v1/round-tag-salt", seed])
}

/// What a vote is bound to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Binding {
    pub chain_id: u64,
    pub height: u64,
    pub round: u32,
    pub seat: Seat,
    pub block: Hash,
}

impl Binding {
    fn aad(&self) -> Vec<u8> {
        let mut out = b"pqtr/tske/v1/layer".to_vec();
        out.extend(self.chain_id.to_le_bytes());
        out.extend(self.height.to_le_bytes());
        out.extend(self.round.to_le_bytes());
        out.extend(self.seat.to_le_bytes());
        out.extend(self.block);
        out
    }
}

/// A seed with the path that opens the validator's commitment at its round.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeedOpening {
    pub seed: Seed,
    pub path: Path,
}

/// What a locked vote carries: the voter's share of everyone's sealing key
/// for the round, and the voter's own payload sealed under its own.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Layer {
    pub opening: SeedOpening,
    /// For each seat after the first 2f+1: its share of the voter's sealing
    /// key minus its pad. The first 2f+1 seats' shares are their pads.
    pub corrections: Vec<Limbs>,
    /// One per seat, over that seat's share.
    pub tags: Vec<[u8; TAG_LEN]>,
    /// The payload under the voter's sealing key (`pqtr_core::body`).
    pub inner: Vec<u8>,
}

/// The most siblings a seed path can have: its index is 32 bits.
pub const MAX_SEED_DEPTH: usize = 32;
/// The longest sealed payload a vote may carry. An honest one holds at most
/// 255 shares of 2560 bytes, each with a path of at most 32 siblings: under
/// 933 kB.
pub const MAX_INNER: usize = 1 << 20;

impl Layer {
    /// Every correction limb is reduced, the seed path is no deeper than
    /// its 32-bit index allows, and no list is longer than a 16-bit count
    /// (the payload, a 32-bit one) can say. [Layer::decode] reads no
    /// precommit's data as a layer that fails this.
    pub fn well_formed(&self) -> bool {
        self.opening.path.siblings.len() <= MAX_SEED_DEPTH
            && self.corrections.len() <= u16::MAX as usize
            && self.tags.len() <= u16::MAX as usize
            && self.inner.len() <= u32::MAX as usize
            && self.corrections.iter().flatten().all(|&c| c < Q)
    }

    /// No list is longer than in an honest layer on a roster of `n` seats.
    /// [Layer::decode] refuses a longer one before it allocates the list.
    pub fn bounded(&self, n: usize) -> bool {
        self.corrections.len() <= n && self.tags.len() <= n && self.inner.len() <= MAX_INNER
    }

    /// The layer on the wire: an injective encoding of whatever the sender
    /// put in it, valid or not. Every list carries its length in 8 bytes
    /// and every limb is written in 4. A precommit carries this as its data
    /// and signs it, so no two layers share a signature. (Limbs packed at Q_BITS
    /// run into each other when one is not reduced, and a length cut to a
    /// shorter field wraps.)
    pub fn encode(&self) -> Vec<u8> {
        let len = |n: usize, out: &mut Vec<u8>| out.extend((n as u64).to_le_bytes());
        let mut out = vec![];
        out.extend(self.opening.seed);
        out.extend(self.opening.path.index.to_le_bytes());
        len(self.opening.path.siblings.len(), &mut out);
        self.opening
            .path
            .siblings
            .iter()
            .for_each(|h| out.extend(h));
        len(self.corrections.len(), &mut out);
        pack_bits(self.corrections.iter().flatten().copied(), 32, &mut out);
        len(self.tags.len(), &mut out);
        self.tags.iter().for_each(|t| out.extend(t));
        len(self.inner.len(), &mut out);
        out.extend(&self.inner);
        out
    }

    /// The inverse of [Self::encode] on layers that are [Self::well_formed]
    /// and [Self::bounded] for `n` seats, with nothing after them. Any other
    /// input is refused before a list is allocated, so a decoded layer
    /// encodes to exactly the bytes it was read from: the signature over the
    /// bytes of a precommit's data is a signature over one layer.
    pub fn decode(mut input: &[u8], n: usize) -> Option<Self> {
        let len = |input: &mut &[u8], most: usize| -> Option<usize> {
            let l = u64::from_le_bytes(pqtr_core::take(input)?);
            usize::try_from(l).ok().filter(|l| *l <= most)
        };
        let seed = pqtr_core::take(&mut input)?;
        let index = u32::from_le_bytes(pqtr_core::take(&mut input)?);
        let depth = len(&mut input, MAX_SEED_DEPTH)?;
        let siblings = (0..depth)
            .map(|_| pqtr_core::take(&mut input))
            .collect::<Option<Vec<Hash>>>()?;
        let count = len(&mut input, n)?;
        let mut corrections = Vec::with_capacity(count);
        for _ in 0..count {
            let mut limbs = [0; LIMBS];
            for x in &mut limbs {
                *x = u32::from_le_bytes(pqtr_core::take(&mut input)?);
            }
            corrections.push(limbs);
        }
        let count = len(&mut input, n)?;
        let tags = (0..count)
            .map(|_| pqtr_core::take(&mut input))
            .collect::<Option<Vec<_>>>()?;
        let inner_len = len(&mut input, MAX_INNER)?;
        if input.len() != inner_len {
            return None;
        }
        let layer = Self {
            opening: SeedOpening {
                seed,
                path: Path { index, siblings },
            },
            corrections,
            tags,
            inner: input.to_vec(),
        };
        layer.well_formed().then_some(layer)
    }

    pub fn digest(&self) -> Hash {
        keccak(&[b"pqtr/tske/v1/layer-digest", &self.encode()])
    }

    /// The length of [Self::encode] by part: (seed and path, corrections,
    /// tags, sealed payload).
    pub fn wire_len(&self) -> (usize, usize, usize, usize) {
        (
            32 + 4 + 8 + 32 * self.opening.path.siblings.len(),
            8 + 4 * LIMBS * self.corrections.len(),
            8 + TAG_LEN * self.tags.len(),
            8 + self.inner.len(),
        )
    }
}

/// One validator's seeds for the epoch. A seed leaves only inside a layer,
/// and is destroyed here when it does.
pub struct RoundSeeds {
    setup: Arc<RoundSetup>,
    pub seat: Seat,
    seeds: Vec<Option<Seed>>,
    /// One per round, never released. Stands in for the seed of a holder
    /// that granted no pad, and is destroyed with the round's seed.
    spares: Vec<Option<Seed>>,
    tree: Tree,
}

impl Drop for RoundSeeds {
    fn drop(&mut self) {
        self.seeds.iter_mut().flatten().for_each(|s| s.zeroize());
        self.spares.iter_mut().flatten().for_each(|s| s.zeroize());
    }
}

impl RoundSeeds {
    /// Derive every seed from `master`, which the caller then destroys.
    pub fn generate(setup: Arc<RoundSetup>, seat: Seat, master: &[u8; 32]) -> Self {
        let seeds: Vec<Option<Seed>> = (0..setup.count())
            .map(|index| {
                Some(
                    Xof::secret(&[
                        b"pqtr/tske/v1/round-seed-derive",
                        master,
                        &setup.id,
                        &seat.to_le_bytes(),
                        &index.to_le_bytes(),
                    ])
                    .bytes(),
                )
            })
            .collect();
        let leaves = seeds
            .iter()
            .zip(0u32..)
            .map(|(s, index)| setup.leaf(seat, index, s.as_ref().expect("fresh")))
            .collect();
        let tree = Tree::new(leaves).expect("at least one round");
        let spares = (0..setup.count())
            .map(|index| {
                Some(
                    Xof::secret(&[
                        b"pqtr/tske/v1/round-spare",
                        master,
                        &setup.id,
                        &index.to_le_bytes(),
                    ])
                    .bytes(),
                )
            })
            .collect();
        Self {
            setup,
            seat,
            seeds,
            spares,
            tree,
        }
    }

    /// The commitment the registry publishes for this validator.
    pub fn root(&self) -> Hash {
        self.tree.root()
    }

    /// The pads this validator's seeds yield for `dealer`, one per enumerated
    /// round. Sent to that dealer alone, over a private authenticated channel.
    pub fn grant(&self, dealer: Seat) -> Vec<Limbs> {
        self.seeds
            .iter()
            .zip(0u32..)
            .map(|(s, index)| {
                s.as_ref()
                    .map_or([0; LIMBS], |s| self.setup.pad(s, self.seat, dealer, index))
            })
            .collect()
    }

    /// The seed of one round with its proof. Honest code reaches this only
    /// through [RoundBook::layer].
    pub(crate) fn open(&self, index: u32) -> Option<SeedOpening> {
        Some(SeedOpening {
            seed: (*self.seeds.get(index as usize)?)?,
            path: self.tree.path(index)?,
        })
    }

    /// Destroy the seed of the round at `index` and the round's stand-in
    /// seed. Each is wiped where it lies: a seed moved out of its place
    /// first leaves its bytes there.
    fn spend(&mut self, index: u32) {
        self.seeds[index as usize].zeroize();
        self.spares[index as usize].zeroize();
    }

    /// The pad that stands in for `holder`'s in this validator's sharing of
    /// the round at `index`, while the round's stand-in seed exists.
    fn stand_in(&self, holder: Seat, index: u32) -> Option<Limbs> {
        self.stand_in_from(index, holder, index)
    }

    /// As [Self::stand_in], from the stand-in seed of the round at `kept`.
    pub(crate) fn stand_in_from(&self, kept: u32, holder: Seat, index: u32) -> Option<Limbs> {
        let spare = self.spares.get(kept as usize)?.as_ref()?;
        Some(self.setup.pad(spare, holder, self.seat, index))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LayerError {
    /// The round has no round key.
    NoRoundKey,
    /// The voter's own seed does not open its commitment.
    Seed,
    Shape,
    /// Fewer than 2f+1 of the seeds at hand give a share whose tag verifies.
    TooFew {
        valid: usize,
        need: usize,
    },
    /// 2f+1 tagged shares interpolate to a key the payload was not sealed
    /// under: the voter's sharing is inconsistent.
    Key,
    Payload,
}

/// The commitments of every validator: what anyone needs to check and open
/// layers.
pub struct RoundKeys {
    pub setup: Arc<RoundSetup>,
    pub roots: BTreeMap<Seat, Hash>,
}

/// Lagrange coefficients at zero by seat set. Openers of one round mostly
/// use one set.
pub type LagrangeCache = BTreeMap<Vec<Seat>, Vec<u32>>;

/// A layer's payload, and the sealing key as proof of what it held.
pub struct Opened {
    pub payload: Vec<u8>,
    pub key: [u8; 32],
}

impl RoundKeys {
    /// Whether the opening is the seat's committed seed for (height, round).
    pub fn seed_ok(&self, seat: Seat, height: u64, round: u32, o: &SeedOpening) -> bool {
        let (Some(index), Some(root)) = (self.setup.index(height, round), self.roots.get(&seat))
        else {
            return false;
        };
        o.path.index == index
            && o.path.verify(
                root,
                self.setup.count(),
                self.setup.leaf(seat, index, &o.seed),
            )
    }

    /// The seeds of (height, round) that these layers release, by seat.
    pub fn seeds<'a>(
        &self,
        height: u64,
        round: u32,
        layers: impl IntoIterator<Item = (Seat, &'a Layer)>,
    ) -> BTreeMap<Seat, [u8; 32]> {
        layers
            .into_iter()
            .filter(|(seat, l)| self.seed_ok(*seat, height, round, &l.opening))
            .map(|(seat, l)| (seat, l.opening.seed))
            .collect()
    }

    /// Open the layer of the vote `bind` with the round's seeds at hand. The
    /// result does not depend on which 2f+1 valid seeds are used, unless the
    /// voter shared its key inconsistently.
    pub fn open(
        &self,
        bind: &Binding,
        layer: &Layer,
        seeds: &BTreeMap<Seat, [u8; 32]>,
        cache: &mut LagrangeCache,
    ) -> Result<Opened, LayerError> {
        let index = self
            .setup
            .index(bind.height, bind.round)
            .ok_or(LayerError::NoRoundKey)?;
        let pads = seeds
            .iter()
            .map(|(&m, seed)| (m, self.setup.released_pad(seed, m, bind.seat, index)));
        self.open_with_pads(bind, layer, pads, cache)
    }

    /// As [Self::open], from candidate pads by holder. A seat counts once,
    /// with the first candidate whose share carries the voter's tag.
    pub(crate) fn open_with_pads(
        &self,
        bind: &Binding,
        layer: &Layer,
        pads: impl IntoIterator<Item = (Seat, Limbs)>,
        cache: &mut LagrangeCache,
    ) -> Result<Opened, LayerError> {
        let setup = &self.setup;
        let (n, t) = (setup.n, setup.threshold());
        let index = setup
            .index(bind.height, bind.round)
            .ok_or(LayerError::NoRoundKey)?;
        if layer.corrections.len() != n - t
            || layer.tags.len() != n
            || layer
                .corrections
                .iter()
                .flatten()
                .any(|&c| c >= crate::params::Q)
        {
            return Err(LayerError::Shape);
        }
        if !self.seed_ok(bind.seat, bind.height, bind.round, &layer.opening) {
            return Err(LayerError::Seed);
        }
        let salt = tag_salt(&layer.opening.seed);
        let mut valid: BTreeMap<Seat, Limbs> = BTreeMap::new();
        for (m, mut share) in pads {
            if m as usize >= n || valid.contains_key(&m) || valid.len() == t {
                continue;
            }
            if let Some(c) = (m as usize).checked_sub(t) {
                share = std::array::from_fn(|l| add(share[l], layer.corrections[c][l]));
            }
            if setup.tag(&salt, index, bind.seat, m, &share) == layer.tags[m as usize] {
                valid.insert(m, share);
            }
        }
        if valid.len() < t {
            return Err(LayerError::TooFew {
                valid: valid.len(),
                need: t,
            });
        }
        let lambda = cache
            .entry(valid.keys().copied().collect())
            .or_insert_with_key(|seats| setup.domain.lagrange_at_zero(seats));
        let mut secret = [0u32; LIMBS];
        for (share, &l) in valid.values().zip(lambda.iter()) {
            for (acc, &x) in secret.iter_mut().zip(share) {
                *acc = add(*acc, mul(l, x));
            }
        }
        let key = setup.sealing_key(index, bind.seat, &secret);
        let payload = open_inner(bind, layer, &key)?;
        Ok(Opened { payload, key })
    }
}

/// Open a layer's payload with its sealing key. The sealing commits to the
/// key, so a layer has one payload whoever opens it.
pub fn open_inner(bind: &Binding, layer: &Layer, key: &[u8; 32]) -> Result<Vec<u8>, LayerError> {
    body::open(key, &bind.aad(), &layer.inner).map_err(|e| match e {
        body::Error::KeyCommitment => LayerError::Key,
        body::Error::Authentication => LayerError::Payload,
    })
}

/// One validator's round-key state: its own seeds and the pads the others
/// granted it. The pads of a round are all the shares of this validator's
/// sealing key of that round: [RoundBook::layer] destroys them with the
/// round's seeds when it has made the round's layer, and
/// [RoundBook::erase_height] those of every round of a decided height.
pub struct RoundBook {
    pub keys: Arc<RoundKeys>,
    pub seeds: RoundSeeds,
    /// By holder, then by round index.
    pads: BTreeMap<Seat, Vec<Limbs>>,
}

impl Drop for RoundBook {
    fn drop(&mut self) {
        self.pads
            .values_mut()
            .for_each(|p| p.as_flattened_mut().zeroize());
    }
}

impl RoundBook {
    /// The pad `holder` granted for the round at `index`, if any.
    #[cfg(test)]
    pub(crate) fn granted(&self, holder: Seat, index: u32) -> Option<Limbs> {
        self.pads.get(&holder)?.get(index as usize).copied()
    }

    /// Every pad this validator's state yields for the round at `index`: a
    /// granted one, or the stand-in for a holder that granted none.
    #[cfg(test)]
    pub(crate) fn held(&self, index: u32) -> Vec<(Seat, Limbs)> {
        (0..self.keys.setup.n as Seat)
            .filter_map(|m| {
                let pad = self
                    .granted(m, index)
                    .or_else(|| self.seeds.stand_in(m, index))?;
                Some((m, pad))
            })
            .collect()
    }

    pub fn new(keys: Arc<RoundKeys>, seeds: RoundSeeds) -> Self {
        let own = seeds.grant(seeds.seat);
        let pads = BTreeMap::from([(seeds.seat, own)]);
        Self { keys, seeds, pads }
    }

    /// Store the pads `holder` granted this validator. The first grant
    /// counts. A grant cannot be checked against the holder's commitment; a
    /// false one costs the holder its own share of this validator's keys.
    pub fn receive(&mut self, holder: Seat, grant: Vec<Limbs>) {
        let setup = &self.keys.setup;
        if (holder as usize) < setup.n
            && grant.len() == setup.count() as usize
            && grant.iter().flatten().all(|&x| x < crate::params::Q)
        {
            self.pads.entry(holder).or_insert(grant);
        }
    }

    /// Destroy what this validator holds for the round at `index`: every
    /// pad it was granted for the round, its own included, the round's
    /// stand-in seed and its seed of the round. The pads are every seat's
    /// share of this validator's sealing key of the round, and the stand-in
    /// seed yields the shares of the seats that granted none, so while they
    /// are kept whoever takes this state reads the layer this validator
    /// sent in the round. After this call its state says nothing about that
    /// key.
    fn spend(&mut self, index: u32) {
        for grant in self.pads.values_mut() {
            grant[index as usize].zeroize();
        }
        self.seeds.spend(index);
    }

    /// Destroy what this validator still holds for a decided height: every
    /// round of the height is spent ([Self::spend]), also those in which it
    /// made no layer.
    pub fn erase_height(&mut self, height: u64) {
        let setup = self.keys.setup.clone();
        for round in 0..setup.rounds {
            if let Some(index) = setup.index(height, round) {
                self.spend(index);
            }
        }
    }

    /// The layer for this validator's locked vote `bind`: its seed of the
    /// round, and `payload` sealed under a key that any 2f+1 seeds of the
    /// round recover. None when the round has no round key or its seed is
    /// gone.
    ///
    /// Making the layer spends the round ([Self::spend]). From then on this
    /// validator's state does not yield the layer's sealing key: whoever
    /// takes the state after the vote opens the layer when 2f+1 seeds of
    /// the round are out, like anyone else. A second call for the round
    /// returns None. The key seals once (`pqtr_core::body` wants a fresh
    /// key for every seal), and an honest validator sends one precommit per
    /// round. A caller that needs the layer again keeps the layer.
    pub fn layer(&mut self, bind: &Binding, payload: &[u8]) -> Option<Layer> {
        let index = self.keys.setup.index(bind.height, bind.round)?;
        let layer = self.make(index, bind, payload);
        self.spend(index);
        layer
    }

    /// The layer of [Self::layer] from a state that is kept: what a corrupt
    /// seat does with the state it holds.
    #[cfg(test)]
    pub(crate) fn layer_unspent(&self, bind: &Binding, payload: &[u8]) -> Option<Layer> {
        self.make(
            self.keys.setup.index(bind.height, bind.round)?,
            bind,
            payload,
        )
    }

    /// The layer of the round at `index` from this state as it is.
    fn make(&self, index: u32, bind: &Binding, payload: &[u8]) -> Option<Layer> {
        let setup = &self.keys.setup;
        let (n, t) = (setup.n, setup.threshold());
        let opening = self.seeds.open(index)?;
        // A holder that granted nothing gets a pad nobody can derive, now or
        // after this vote: its share never verifies, and the others still
        // carry the key.
        let mut pads: Zeroizing<Vec<Limbs>> = Zeroizing::new(Vec::with_capacity(n));
        for m in 0..n as Seat {
            pads.push(match self.pads.get(&m) {
                Some(grant) => grant[index as usize],
                None => self.seeds.stand_in(m, index)?,
            });
        }
        // The sharing polynomial of degree 2f goes through the first 2f+1
        // pads. Its value at zero is the secret; at every later seat's point
        // it differs from that seat's pad by the correction.
        let at = |row: usize| -> Limbs {
            let basis = &setup.basis[row * t..(row + 1) * t];
            let mut acc = [0u64; LIMBS];
            for (pad, &b) in pads[..t].iter().zip(basis) {
                for (a, &x) in acc.iter_mut().zip(pad) {
                    *a += mul(b, x) as u64;
                }
            }
            let value = acc.map(reduce);
            acc.zeroize();
            value
        };
        let salt = tag_salt(&opening.seed);
        let mut corrections = Vec::with_capacity(n - t);
        let mut tags = Vec::with_capacity(n);
        for (m, pad) in (0..n as Seat).zip(pads.iter()) {
            let mut share = match (m as usize).checked_sub(t) {
                None => *pad,
                Some(k) => {
                    let share = at(1 + k);
                    corrections.push(std::array::from_fn(|l| sub(share[l], pad[l])));
                    share
                }
            };
            tags.push(setup.tag(&salt, index, bind.seat, m, &share));
            share.zeroize();
        }
        let mut secret = at(0);
        let mut key = setup.sealing_key(index, bind.seat, &secret);
        secret.zeroize();
        let inner = body::seal(&key, &bind.aad(), payload).ok();
        key.zeroize();
        Some(Layer {
            opening,
            corrections,
            tags,
            inner: inner?,
        })
    }
}
