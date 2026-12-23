//! Construction S with ramp-packed sliced wraps. Research prototype.
//!
//! A committee is built only from registrations whose proof of well-formed
//! keys verified (`Setup::admit`). No side-channel protection, persistent
//! one-release guard or production sampler.
mod block;
mod cipher;
mod field;
mod index;
mod proof;
mod ring;
mod wire;
mod zq;

pub use block::{Entry, Invalid, KeyPart, Opened, Settled, release_len, settle};
pub use index::ChallengeCode;
use ring::{D, Poly, Ring};
use sha3::{
    Shake256,
    digest::{ExtendableOutput, Update, XofReader},
};
use wire::{pack, unpack};

pub type Hash = [u8; 32];
type Vector = Vec<Poly>;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    Parameters,
    Entropy,
    Registration(usize),
    InvalidRelease(usize),
    Duplicate(usize),
    TooFew,
    Ciphertext,
}

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum Mode {
    /// One packed polynomial, t-16 perfectly private shares.
    Ramp,
    /// Eight parallel two-symbol packings. t-1 leaves 128 bits unknown.
    Exact128,
}
impl Mode {
    fn width(self) -> usize {
        match self {
            Self::Ramp => 1,
            Self::Exact128 => 8,
        }
    }
}

fn xof(parts: &[&[u8]]) -> impl XofReader + use<> {
    let mut h = Shake256::default();
    for part in parts {
        h.update(part);
    }
    h.finalize_xof()
}
fn read<const N: usize>(rng: &mut impl XofReader) -> [u8; N] {
    let mut buf = [0; N];
    rng.read(&mut buf);
    buf
}
fn entropy() -> Result<Hash, Error> {
    let mut seed = [0; 32];
    getrandom::fill(&mut seed).map_err(|_| Error::Entropy)?;
    Ok(seed)
}

pub struct Setup {
    n: usize,
    code: ChallengeCode,
    k: usize,
    bits: usize,
    du: usize,
    ring: Ring,
    field: zq::Field,
    shape: proof::Shape,
    matrix: Vector,
    domain: Hash,
}

/// The slots a member registers for at once, under one proof.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Epoch {
    pub number: u64,
    pub first_slot: u64,
    /// At most `EPOCH_SLOTS`.
    pub slots: usize,
}
pub const EPOCH_SLOTS: usize = 256;
/// Module rank of the specified parameter set.
pub const RANK: usize = 5;

/// What a member posts for an epoch: one pair per slot, in slot order, and
/// one proof that every column of them is A^T x + x' with ternary x, x'.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Registration {
    pub pairs: Vec<Vec<u8>>,
    pub proof: Vec<u8>,
}

/// A registration whose proof verified for this member and epoch. Only
/// `Setup::admit` makes one.
pub struct Admitted {
    member: usize,
    epoch: Epoch,
    pairs: Vec<Vec<u8>>,
}

/// One slot's samples: x, x', y, y'.
type Samples = [Vector; 4];

impl Setup {
    /// The specified parameter set: rank 5. Public seed, independent of
    /// member keys. Sizes follow params.py, taking the next larger
    /// committee size for intermediate n.
    pub fn new(seed: Hash, n: usize) -> Result<Self, Error> {
        Self::with_rank(seed, n, RANK)
    }

    /// Rank 4, for comparison only. A member may register x = c0 * y with
    /// every coefficient at +-1, so that its key for a block whose
    /// challenge is c0 has every coefficient at +-2. At rank 4 and the
    /// largest committee of each modulus (128, 512, 2048) the bound on a
    /// decoding failure of that member's own wrap is then 2^-98, short
    /// of the 2^-128 target (13.1 standard deviations). Rank 5 with
    /// 12 bits of c1 keeps at least 14.5 standard deviations at every
    /// committee size.
    pub fn comparison_rank_4(seed: Hash, n: usize) -> Result<Self, Error> {
        Self::with_rank(seed, n, 4)
    }

    fn with_rank(seed: Hash, n: usize, k: usize) -> Result<Self, Error> {
        if !(1..=2048).contains(&n) || !(4..=5).contains(&k) {
            return Err(Error::Parameters);
        }
        let bits = match n {
            1..=128 => 24,
            129..=512 => 25,
            _ => 26,
        };
        // Rank 5 keeps 12 bits of c1 at every committee size: with 11, the
        // worst key a member may register misses the failure target for
        // n in 129..=256 and 513..=1024.
        let du = if k == 5 { 12 } else { 11 };
        let ring = Ring::new(bits);
        let field = zq::Field::new(ring.q as u32, bits);
        let shape = proof::Shape::standard();
        debug_assert!(shape.query_bits() >= 128.0 && shape.challenge_bits(field.q) >= 128.0);
        let domain = read(&mut xof(&[
            b"srpw/1/setup",
            &seed,
            &(n as u32).to_le_bytes(),
            &[k as u8, bits as u8, du as u8],
        ]));
        let mut rng = xof(&[b"srpw/1/matrix", &domain]);
        let matrix = ring.matrix(
            (0..k * k)
                .map(|_| {
                    std::array::from_fn(|_| {
                        loop {
                            let x = (u32::from_le_bytes(read(&mut rng)) >> (32 - bits)) as i32;
                            if x < ring.q {
                                break x;
                            }
                        }
                    })
                })
                .collect(),
        );
        Ok(Self {
            n,
            code: ChallengeCode::for_committee(n).ok_or(Error::Parameters)?,
            k,
            bits,
            du,
            ring,
            field,
            shape,
            matrix,
            domain,
        })
    }

    fn fits(&self, epoch: &Epoch, member: usize) -> bool {
        member < self.n && epoch.slots >= 1 && 2 * epoch.slots <= self.shape.ell
    }

    /// Member numbers are zero-based roster indices. The registration is
    /// bound to (setup, epoch, member) by its proof. One secret per slot.
    pub fn register(
        &self,
        epoch: &Epoch,
        member: usize,
    ) -> Result<(Registration, Vec<Secret>), Error> {
        if !self.fits(epoch, member) {
            return Err(Error::Registration(member));
        }
        Ok(self.register_seeded(epoch, member, entropy()?))
    }

    fn register_seeded(
        &self,
        epoch: &Epoch,
        member: usize,
        seed: Hash,
    ) -> (Registration, Vec<Secret>) {
        let samples = self.samples(epoch, member, seed);
        let (pairs, secrets, witness) = self.build(member, samples);
        let columns = self.columns(&pairs).unwrap();
        let proof = proof::Ctx::new(self, self.shape)
            .prove(
                &self.statement(epoch, member, &pairs),
                &columns,
                &witness,
                &seed,
            )
            .expect("ternary samples");
        (Registration { pairs, proof }, secrets)
    }

    /// For measurement: the pairs of an epoch without their proof. Returns
    /// their total length.
    #[doc(hidden)]
    pub fn keygen_only(&self, epoch: &Epoch, member: usize) -> usize {
        let samples = self.samples(epoch, member, [0; 32]);
        self.build(member, samples).0.iter().map(Vec::len).sum()
    }

    fn samples(&self, epoch: &Epoch, member: usize, seed: Hash) -> Vec<Samples> {
        (0..epoch.slots as u64)
            .map(|i| {
                let mut rng = xof(&[
                    b"srpw/1/register",
                    &self.domain,
                    &(epoch.first_slot + i).to_be_bytes(),
                    &(member as u32).to_be_bytes(),
                    &seed,
                ]);
                std::array::from_fn(|_| {
                    (0..self.k)
                        .map(|_| {
                            std::array::from_fn(|_| {
                                loop {
                                    let [v] = read(&mut rng);
                                    if v < 255 {
                                        break (v % 3) as i32 - 1;
                                    }
                                }
                            })
                        })
                        .collect()
                })
            })
            .collect()
    }

    /// Pairs, secrets and the proof's witness (x then y of every slot).
    fn build(
        &self,
        member: usize,
        samples: Vec<Samples>,
    ) -> (Vec<Vec<u8>>, Vec<Secret>, Vec<Vec<u32>>) {
        let mut out = (vec![], vec![], vec![]);
        for [x, x1, y, y1] in samples {
            let a = self.product_plus(&x, &x1, true);
            let b = self.product_plus(&y, &y1, true);
            out.0
                .push(pack(a.into_iter().chain(b).flatten(), self.bits));
            for v in [&x, &y] {
                let column = v.iter().flatten().map(|&c| self.field.signed(c as i64));
                out.2.push(column.collect());
            }
            out.1.push(Secret {
                member,
                code: self.code,
                x,
                y,
            });
        }
        out
    }

    /// The columns of well-sized pairs with every entry below q.
    fn columns(&self, pairs: &[Vec<u8>]) -> Option<Vec<Vec<u32>>> {
        let half = self.k * D;
        let mut out = Vec::with_capacity(2 * pairs.len());
        for raw in pairs {
            if raw.len() != 2 * half * self.bits / 8 {
                return None;
            }
            let values: Vec<u32> = unpack(raw, self.bits).map(|v| v as u32).collect();
            if values.iter().any(|&v| v >= self.field.q) {
                return None;
            }
            out.push(values[..half].to_vec());
            out.push(values[half..].to_vec());
        }
        Some(out)
    }

    fn statement(&self, epoch: &Epoch, member: usize, pairs: &[Vec<u8>]) -> Hash {
        let mut h = Shake256::default();
        h.update(b"srpw/1/keyproof/statement");
        h.update(&self.domain);
        h.update(&(member as u32).to_be_bytes());
        h.update(&epoch.number.to_be_bytes());
        h.update(&epoch.first_slot.to_be_bytes());
        let shape = self.shape;
        for x in [epoch.slots, shape.ell, shape.h, shape.cosets, shape.t] {
            h.update(&(x as u32).to_be_bytes());
        }
        for raw in pairs {
            h.update(raw);
        }
        read(&mut h.finalize_xof())
    }

    /// Check a posted registration. A failure names the member, and
    /// nothing of the registration is usable.
    pub fn admit(
        &self,
        epoch: &Epoch,
        member: usize,
        posted: &Registration,
    ) -> Result<Admitted, Error> {
        let refuse = Err(Error::Registration(member));
        if !self.fits(epoch, member) || posted.pairs.len() != epoch.slots {
            return refuse;
        }
        let Some(columns) = self.columns(&posted.pairs) else {
            return refuse;
        };
        let statement = self.statement(epoch, member, &posted.pairs);
        if !proof::Ctx::new(self, self.shape).verify(&statement, &columns, &posted.proof) {
            return refuse;
        }
        Ok(Admitted {
            member,
            epoch: *epoch,
            pairs: posted.pairs.clone(),
        })
    }

    /// For tests: a smaller proof shape, so that large committees register
    /// quickly. The statement binds the shape.
    #[cfg(test)]
    fn with_shape(mut self, shape: proof::Shape) -> Self {
        self.shape = shape;
        self
    }

    /// For tests: the prover's algorithm run on pairs and a witness that
    /// need not match, with a pair encoding that need not be canonical.
    #[cfg(test)]
    fn register_with(
        &self,
        epoch: &Epoch,
        member: usize,
        pairs: Vec<Vec<u8>>,
        witness: &[Vec<u32>],
    ) -> Registration {
        let half = self.k * D;
        let columns: Vec<Vec<u32>> = pairs
            .iter()
            .flat_map(|raw| {
                let values: Vec<u32> = unpack(raw, self.bits)
                    .map(|v| v as u32 % self.field.q)
                    .collect();
                [values[..half].to_vec(), values[half..].to_vec()]
            })
            .collect();
        let statement = self.statement(epoch, member, &pairs);
        let (proof, _) = proof::Ctx::new(self, self.shape).prove_any(
            &statement,
            &columns,
            witness,
            &[9; 32],
            |_, _| (),
        );
        Registration { pairs, proof }
    }

    fn product_plus(&self, x: &[Poly], e: &[Poly], transpose: bool) -> Vector {
        let mut v = self.ring.apply(&self.matrix, x, transpose);
        for (z, &d) in v.iter_mut().flatten().zip(e.iter().flatten()) {
            *z = (*z + d).rem_euclid(self.ring.q);
        }
        v
    }

    /// The committee of a slot, from admitted registrations in roster
    /// order, all of one epoch.
    pub fn committee(
        &self,
        slot: u64,
        roster: &[Admitted],
        t: usize,
        mode: Mode,
    ) -> Result<Committee<'_>, Error> {
        let Some(first) = roster.first() else {
            return Err(Error::Parameters);
        };
        let epoch = first.epoch;
        let index = slot.wrapping_sub(epoch.first_slot);
        if index >= epoch.slots as u64 {
            return Err(Error::Parameters);
        }
        if let Some(i) =
            (0..roster.len()).find(|&i| roster[i].member != i || roster[i].epoch != epoch)
        {
            return Err(Error::Registration(i));
        }
        let pairs: Vec<&[u8]> = roster
            .iter()
            .map(|a| &a.pairs[index as usize][..])
            .collect();
        self.committee_of(slot, &pairs, t, mode)
    }

    /// Decode full precision columns, in roster order. This checks syntax
    /// only: with shared sender randomness, columns that nobody proved
    /// well formed let their owners read every other member's wrap.
    fn committee_of(
        &self,
        slot: u64,
        roster: &[&[u8]],
        t: usize,
        mode: Mode,
    ) -> Result<Committee<'_>, Error> {
        if roster.len() != self.n || t > self.n || t < 16 / mode.width() {
            return Err(Error::Parameters);
        }
        let mut h = Shake256::default();
        h.update(b"srpw/1/roster");
        h.update(&self.domain);
        h.update(&slot.to_be_bytes());
        h.update(&(t as u32).to_be_bytes());
        h.update(&[mode.width() as u8]);
        let mut pairs = Vec::with_capacity(self.n);
        for (i, raw) in roster.iter().enumerate() {
            if raw.len() != 2 * self.k * D * self.bits / 8 {
                return Err(Error::Registration(i));
            }
            let mut pair = vectors(unpack(raw, self.bits), 2 * self.k);
            if pair.iter().flatten().any(|&v| v >= self.ring.q) {
                return Err(Error::Registration(i));
            }
            h.update(raw);
            let b = pair.split_off(self.k);
            pairs.push((pair, b));
        }
        Ok(Committee {
            setup: self,
            pairs,
            t,
            mode,
            domain: read(&mut h.finalize_xof()),
        })
    }
}

fn vectors(mut coeffs: impl Iterator<Item = i32>, k: usize) -> Vector {
    (0..k)
        .map(|_| std::array::from_fn(|_| coeffs.next().unwrap()))
        .collect()
}

/// x + c*y with c = ±X^shift, member `member`'s challenge for the block
/// hash `id` under the committee's code (`index`), in signed
/// representatives. Public inputs need no reduction until the next product
/// or residual check.
fn identity(x: &[Poly], y: &[Poly], code: &ChallengeCode, member: usize, id: &Hash) -> Vector {
    let (shift, sign) = code.challenge(id, member);
    x.iter()
        .zip(y)
        .map(|(a, b)| {
            std::array::from_fn(|h| {
                let v = b[(D + h - shift) % D] * sign;
                a[h] + if h < shift { -v } else { v }
            })
        })
        .collect()
}

pub struct Secret {
    member: usize,
    code: ChallengeCode,
    x: Vector,
    y: Vector,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Release {
    pub member: usize,
    pub bytes: Vec<u8>,
}

impl Secret {
    /// Consumes the slot secret. Never issue two releases for this pair.
    pub fn release(self, id: &Hash) -> Release {
        let z = identity(&self.x, &self.y, &self.code, self.member, id);
        Release {
            member: self.member,
            bytes: pack(z.into_iter().flatten().map(|v| v + 2), 3),
        }
    }
}

pub struct Committee<'s> {
    setup: &'s Setup,
    pairs: Vec<(Vector, Vector)>,
    t: usize,
    mode: Mode,
    domain: Hash,
}

/// Reusable for every transaction on this block.
pub struct Combined<'c, 's> {
    committee: &'c Committee<'s>,
    id: Hash,
    keys: Vec<(usize, Vector)>,
}

impl<'s> Committee<'s> {
    fn public_key(&self, i: usize, id: &Hash) -> Vector {
        let (a, b) = &self.pairs[i];
        identity(a, b, &self.setup.code, i, id)
    }
    fn checked(&self, id: &Hash, r: &Release) -> Result<Vector, Error> {
        let s = self.setup;
        let i = r.member;
        if i >= s.n || r.bytes.len() != s.k * D * 3 / 8 {
            return Err(Error::InvalidRelease(i));
        }
        let z = vectors(unpack(&r.bytes, 3).map(|v| v - 2), s.k);
        if z.iter().flatten().any(|&v| v > 2) {
            return Err(Error::InvalidRelease(i));
        }
        let az = s.ring.apply(&s.matrix, &z, true);
        let u = self.public_key(i, id);
        if u.iter().flatten().zip(az.iter().flatten()).any(|(&a, &b)| {
            let d = (a - b).rem_euclid(s.ring.q);
            d > 2 && d < s.ring.q - 2
        }) {
            return Err(Error::InvalidRelease(i));
        }
        Ok(z)
    }
    pub fn check(&self, id: &Hash, r: &Release) -> Result<(), Error> {
        self.checked(id, r).map(drop)
    }
    /// Verify all supplied releases, retain the first t distinct keys.
    pub fn combine(&self, id: &Hash, releases: &[Release]) -> Result<Combined<'_, 's>, Error> {
        let mut seen = vec![false; self.setup.n];
        let mut keys = Vec::with_capacity(self.t);
        for r in releases {
            let z = self.checked(id, r)?;
            if seen[r.member] {
                return Err(Error::Duplicate(r.member));
            }
            seen[r.member] = true;
            if keys.len() < self.t {
                keys.push((r.member, z))
            }
        }
        if keys.len() < self.t {
            return Err(Error::TooFew);
        }
        Ok(Combined {
            committee: self,
            id: *id,
            keys,
        })
    }
}

#[cfg(test)]
pub(crate) mod tests;
