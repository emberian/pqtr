//! One parameter set. The derivation is `research/params.py`; its output is
//! `research/params.out`, which lists hand Core-SVP formulas (primal only)
//! beside lattice-estimator figures that include the dual-hybrid attack.
use crate::field::Cbd;
use crate::shamir::Domain;
use pqtr_core::sig::VerifyKey;
use pqtr_core::{Hash, Slot, keccak};

pub type Seat = u16;

/// Ring degree: R_q = Z_q[X]/(X^256 + 1).
pub const N: usize = 256;
/// Default module rank (classical 128-bit Core-SVP target).
pub const K: usize = 4;
/// Quantum-parity module rank (>= 150 quantum Core-SVP bits, ML-KEM-768 parity).
pub const K5: usize = 5;
/// 737281 = 45 * 2^14 + 1: NTT-friendly for the ring (512 | q-1) and for
/// share domains of up to 2^14 seats. The smallest such prime whose noise
/// capacity carries 2000 validators all dealing ([projection_budget]).
pub const Q: u32 = 737_281;
pub const Q_BITS: u32 = 20;
/// Rows of the shortness projection.
pub const ROWS: usize = 256;
/// Width of a linear fingerprint over Z_q: soundness q^-8 < 2^-154 per attempt.
pub const FP: usize = 8;
/// Centered binomial of honest dealer secrets and of sender coins (standard
/// deviation 1).
pub const ETA: Cbd = Cbd::fixed(2);
/// Centered binomial of the projection mask: variance 2208, standard
/// deviation 46.99. The mask width sets how much of (s_i, e_i) the published
/// projections leak ([HINT_BITS]), and through EV2 how many dealers q
/// carries: this is the widest the sampler draws that leaves room for 2000
/// (every validator may deal up to 2016; some dealer set keeps the full
/// threshold up to 2652).
pub const ETA_Y: Cbd = Cbd::fixed(4416);
/// Mean squared norm of an honest dealer's projection v = R x + y:
/// ROWS * (2KN/2 + ETA_Y/2) = 827392.
pub const EV2: u64 = (ROWS * (KN + ETA_Y.eta() / 2)) as u64;
/// A dealer whose projection has a squared norm above this is named and the
/// pool is abandoned: 5/2 * EV2. An honest dealer cannot resample (the
/// projection matrix is drawn after it has committed), so the bound sits
/// where an honest projection exceeds it with probability below 2^-80
/// (`research/params.py`). It bounds no key: it only keeps one dealer from
/// using up the budget of [projection_budget].
pub const BV2: u64 = 5 * EV2 / 2;
/// Largest key norm ||(s, e)|| for which decryption fails with probability at
/// most 2^-128 at this q with v compressed to DV bits, rounded down.
pub const NOISE_CAP: f64 = 12_538.0;
/// Constant of the detection lemma for ROWS rows and a tail of 2^-136
/// (`research/lemma.py`): for any fixed x and shift y,
/// Pr[||R x + y mod q||^2 <= RHO * b^2] <= 2^-136 whenever ||x|| >= b.
pub const RHO: f64 = 25.46;
/// A sign candidate is accepted iff the signed sum of the qualified dealers'
/// projections, reduced mod q, has squared norm at most this:
/// RHO * NOISE_CAP^2, rounded down. By the lemma the key of an accepted
/// candidate has norm at most NOISE_CAP.
pub const AGG2: u64 = 4_002_348_764;
/// Sign vectors drawn per slot. The key uses the first one that is accepted.
pub const CANDIDATES: usize = 128;
/// The allowance for the honest dealers in [projection_budget]: their
/// projections' squared norms sum to at most HONEST_SUM * EV2 each on
/// average. For the several hundred honest dealers of a roster where the
/// budget is tight that holds with overwhelming probability
/// (`research/params.py`).
pub const HONEST_SUM: f64 = 1.15;
/// AGG2 must be at least this multiple of the largest sum of squared
/// projection norms. The signed sum's squared norm has that sum as its mean
/// over the signs, so each candidate is accepted with probability at least
/// 1 - 1/ACCEPT_MARGIN, whatever the corrupt dealers committed. This is
/// about whether generation ends with a pool. The bound on the key does not
/// depend on it.
pub const ACCEPT_MARGIN: f64 = 1.5;
/// Bits kept per coefficient of the ciphertext component v.
pub const DV: u32 = 5;

pub const KN: usize = K * N;
pub const K5_KN: usize = K5 * N;
/// Mean squared norm and per-dealer bound for the rank-5 quantum-parity profile:
/// ROWS * (2 * 1280 / 2 + 4416 / 2) = 892928, BV2 = 2232320.
pub const K5_EV2: u64 = (ROWS * (K5_KN + ETA_Y.eta() / 2)) as u64;
pub const K5_BV2: u64 = 5 * K5_EV2 / 2;
/// Coordinates a dealer shares per slot: s, e, the projection mask y, the
/// release-fingerprint mask mu and the degree-test mask z.
pub const OFF_S: usize = 0;
pub const OFF_E: usize = KN;
pub const OFF_Y: usize = 2 * KN;
pub const OFF_MU: usize = OFF_Y + ROWS;
pub const OFF_Z: usize = OFF_MU + FP;
/// The coordinates of a pool with one pass. Each further pass adds one
/// projection mask of ROWS coordinates after them ([Setup::slot_coords],
/// [Setup::off_y]).
pub const SLOT_BASE: usize = OFF_Z + FP;
/// Passes a pool has unless its setup says otherwise: the first, and one
/// more if the first names a dealer.
pub const MASKS: usize = 2;
/// The most passes the protocol has phases for. [Setup] admits fewer: only
/// a count whose figure in [HINT_BITS] meets [TARGET_BITS].
pub const MAX_MASKS: usize = 3;
/// What every admitted setup meets: Core-SVP bits of one honest dealer's
/// contribution (s, e) given its public key part and every hint the pool
/// can publish about it. Every pass publishes ROWS noisy projections of
/// each contribution under a new matrix, and a dealer corrupted after
/// phase 6 gives up those of every pass, so a pool of p passes counts
/// p * ROWS hints. The figure is the lattice estimator's, the lower of
/// primal uSVP and dual-hybrid, for the contribution narrowed by the
/// isotropic bound, and it is read on the pessimistic column: the top
/// singular value of the hint matrix taken as the largest among 2^64
/// seeds, because the last poster of phase 4 can try seeds.
pub const TARGET_BITS: f64 = 128.0;
/// Quantum Core-SVP target (0.265 * beta) of the rank-5 profile: ML-KEM-768
/// parity (>= 150 quantum Core-SVP bits across up to 3 hint passes).
pub const QUANTUM_TARGET_BITS: f64 = 150.0;
/// Per number of passes, 1 to [MAX_MASKS]: classical Core-SVP figure (0.292 * beta)
/// for a matrix nobody chose, and on the pessimistic column (`research/params.out`,
/// the section on hint sets; a test compares). Three passes are under [TARGET_BITS].
pub const HINT_BITS: [(f64, f64); MAX_MASKS] = [(131.7, 129.9), (130.5, 128.8), (129.7, 127.8)];
/// Quantum Core-SVP bits (0.265 * beta) of a rank-4 contribution for 1 to [MAX_MASKS]
/// passes: unground and on the 2^64-ground column (`research/params.out`).
pub const HINT_QUANTUM_BITS: [(f64, f64); MAX_MASKS] =
    [(119.2, 117.9), (118.5, 116.9), (117.7, 115.8)];
/// Classical Core-SVP bits (0.292 * beta) of a rank-5 contribution for 1 to [MAX_MASKS]
/// passes (`research/params.out`).
pub const K5_HINT_BITS: [(f64, f64); MAX_MASKS] =
    [(171.8, 169.4), (170.0, 167.7), (168.8, 165.9)];
/// Quantum Core-SVP bits (0.265 * beta) of a rank-5 contribution for 1 to [MAX_MASKS]
/// passes (`research/params.out`): all >= 150.0 quantum Core-SVP bits.
pub const K5_HINT_QUANTUM_BITS: [(f64, f64); MAX_MASKS] =
    [(155.8, 153.7), (154.2, 152.1), (153.2, 150.5)];

/// Module rank profile of a pool generation.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Rank {
    /// Rank 4 (`n = 1024`): >= 128.8 classical Core-SVP bits (116.9 quantum) at 2 passes,
    /// carrying up to `n = 2016` all-dealing at `q = 737281`.
    #[default]
    K4 = 4,
    /// Rank 5 (`n = 1280`): >= 152.1 quantum Core-SVP bits (167.7 classical) at 2 passes
    /// (>= 150.5 quantum at 3 passes), carrying up to `n = 1868` all-dealing (and
    /// `n = 2457` full `2f` threshold) at `q = 737281`.
    K5 = 5,
}

impl Rank {
    pub const fn k(self) -> usize {
        self as usize
    }

    pub const fn kn(self) -> usize {
        self.k() * N
    }

    pub const fn ev2(self) -> u64 {
        match self {
            Self::K4 => EV2,
            Self::K5 => K5_EV2,
        }
    }

    pub const fn bv2(self) -> u64 {
        match self {
            Self::K4 => BV2,
            Self::K5 => K5_BV2,
        }
    }

    pub const fn target_bits(self) -> f64 {
        match self {
            Self::K4 => TARGET_BITS,
            Self::K5 => QUANTUM_TARGET_BITS,
        }
    }

    pub fn hint_classical_bits(self, masks: usize) -> Option<f64> {
        let table = match self {
            Self::K4 => &HINT_BITS,
            Self::K5 => &K5_HINT_BITS,
        };
        Some(table.get(masks.checked_sub(1)?)?.1)
    }

    pub fn hint_quantum_bits(self, masks: usize) -> Option<f64> {
        let table = match self {
            Self::K4 => &HINT_QUANTUM_BITS,
            Self::K5 => &K5_HINT_QUANTUM_BITS,
        };
        Some(table.get(masks.checked_sub(1)?)?.1)
    }

    /// The Core-SVP figure checked against [`Self::target_bits`]: classical for
    /// [`Self::K4`], quantum (`0.265 * beta`) for [`Self::K5`].
    pub fn admitted_bits(self, masks: usize) -> Option<f64> {
        match self {
            Self::K4 => self.hint_classical_bits(masks),
            Self::K5 => self.hint_quantum_bits(masks),
        }
    }

    pub fn projection_budget(self, dealers: usize, f: usize) -> f64 {
        let bad = f.min(dealers);
        HONEST_SUM * (dealers - bad) as f64 * self.ev2() as f64 + bad as f64 * self.bv2() as f64
    }
}

/// Core-SVP bits of a rank-4 contribution in a pool of `masks` passes, on the
/// column [TARGET_BITS] is measured on.
pub fn hint_bits(masks: usize) -> Option<f64> {
    Rank::K4.hint_classical_bits(masks)
}

/// Quantum Core-SVP bits (`0.265 * beta`) of a rank-4 contribution in a pool
/// of `masks` passes, on the 2^64-ground column.
pub fn hint_quantum_bits(masks: usize) -> Option<f64> {
    Rank::K4.hint_quantum_bits(masks)
}

/// A slot with this outcome is released when its round decides anything.
pub const OUTCOME_ANY: u32 = u32::MAX;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SetupError {
    Roster,
    Dealers,
    Slots,
    /// More dealers than the noise capacity carries: corrupt dealers could
    /// make every sign candidate fail ([projection_budget]).
    Inflation,
    /// f or fewer dealers: the Byzantine seats could be all of them, and
    /// between them the dealers know every key of the pool.
    NoHonestDealer,
    /// The dealer set protects against `have` colluders, fewer than `asked`.
    Privacy {
        have: usize,
        asked: usize,
    },
    /// No pass, or more passes than [MAX_MASKS].
    Masks,
    /// A contribution in a pool of this many passes is under [TARGET_BITS]
    /// ([hint_bits]).
    UnderTarget {
        masks: usize,
    },
}

/// Public description of one pool generation. Everything a validator needs to
/// interpret the board.
pub struct Setup {
    pub rank: Rank,
    pub chain_id: u64,
    pub epoch: u64,
    pub pool: u32,
    pub n: usize,
    /// Byzantine bound, floor((n-1)/3).
    pub f: usize,
    /// Shamir degree 2f: any 2f shares are independent of the key and 2f+1
    /// reconstruct.
    pub d: usize,
    /// The largest coalition that learns nothing about an unreleased key of
    /// this pool: [privacy_threshold] of the dealer set. It is 2f only when
    /// at least 2f+1 seats deal.
    pub privacy: usize,
    /// Projection passes this pool can make, at most two at [TARGET_BITS].
    /// A pass that names a dealer is followed by another without it while
    /// a mask is left; the pool is lost only if `masks` passes in a row
    /// each name a dealer.
    pub masks: usize,
    pub dealers: Vec<Seat>,
    pub slots: Vec<Slot>,
    pub roster: Vec<VerifyKey>,
    pub domain: Domain,
    /// Per slot, the public matrix in the transform domain.
    pub matrices: Vec<crate::ring::Matrix>,
    pub id: Hash,
}

/// The largest coalition that learns nothing about an unreleased key when
/// `dealers` of `n` seats deal: min(2f, dealers - 1).
///
/// A coalition holds a key once it has 2f+1 shares of it, or once it contains
/// every dealer, because the dealers know all the contributions between them.
/// Short of both, some dealer is outside the coalition, the coalition holds
/// at most 2f shares of that dealer's degree-2f sharing, and the key is as
/// hidden as that dealer's contribution. The count does not depend on how or
/// when the coalition forms: a dealer committee is public before generation,
/// so it names the seats to corrupt or to bribe.
///
/// Two conditions sit under the number. The dealer outside the coalition
/// must not have its shares opened on the board, which happens when its
/// private openings arrive late (see `validator`). And its contribution is a
/// Module-LWE instance with hints, hard only heuristically.
pub fn privacy_threshold(n: usize, dealers: usize) -> usize {
    (2 * (n.saturating_sub(1) / 3)).min(dealers.saturating_sub(1))
}

/// Largest sum of squared projection norms over a qualified set of `dealers`
/// seats of which up to f are corrupt: each corrupt dealer at BV2 (above
/// that it is named and the pool abandoned), the honest ones at HONEST_SUM
/// times their mean. No dealer is assumed honest.
///
/// The key norm does not grow with this number. A slot's key is the sum of
/// the contributions under signs drawn after every contribution is fixed,
/// and a sign vector is used only if the signed sum of the projections is
/// within AGG2, which bounds the key by NOISE_CAP whatever the dealers
/// committed. What grows with the number of dealers is the size of that
/// signed sum, and with it the chance that a candidate is refused.
pub fn projection_budget(dealers: usize, f: usize) -> f64 {
    Rank::K4.projection_budget(dealers, f)
}

impl Setup {
    /// A pool with the full collusion threshold: no 2f seats together learn
    /// anything about an unreleased key. Needs at least 2f+1 dealers.
    pub fn new(
        chain_id: u64,
        epoch: u64,
        pool: u32,
        roster: Vec<VerifyKey>,
        dealers: Vec<Seat>,
        slots: Vec<Slot>,
    ) -> Result<Self, SetupError> {
        let full = 2 * (roster.len().saturating_sub(1) / 3);
        Self::with_privacy(chain_id, epoch, pool, roster, dealers, slots, full)
    }

    /// A pool whose dealer set must protect against at least `privacy`
    /// colluders. The pool's own figure, which may be higher, is in
    /// [Setup::privacy]. Refused whatever is asked: f or fewer dealers.
    pub fn with_privacy(
        chain_id: u64,
        epoch: u64,
        pool: u32,
        roster: Vec<VerifyKey>,
        dealers: Vec<Seat>,
        slots: Vec<Slot>,
        privacy: usize,
    ) -> Result<Self, SetupError> {
        Self::with_masks(
            chain_id, epoch, pool, roster, dealers, slots, privacy, MASKS,
        )
    }

    /// As [Self::with_privacy], with `masks` projection passes instead of
    /// [MASKS]. With one pass a named dealer costs the pool; each further
    /// pass costs ROWS shared coordinates per slot and hint bits, and a
    /// count under [TARGET_BITS] is refused.
    #[allow(clippy::too_many_arguments)]
    pub fn with_masks(
        chain_id: u64,
        epoch: u64,
        pool: u32,
        roster: Vec<VerifyKey>,
        dealers: Vec<Seat>,
        slots: Vec<Slot>,
        privacy: usize,
        masks: usize,
    ) -> Result<Self, SetupError> {
        Self::with_target(
            chain_id,
            epoch,
            pool,
            roster,
            dealers,
            slots,
            privacy,
            masks,
            TARGET_BITS,
        )
    }

    /// A setup with every pass the protocol has phases for, whatever its
    /// hint figure: the tests of the pass mechanism run three.
    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn below_target(
        chain_id: u64,
        epoch: u64,
        pool: u32,
        roster: Vec<VerifyKey>,
        dealers: Vec<Seat>,
        slots: Vec<Slot>,
        privacy: usize,
        masks: usize,
    ) -> Result<Self, SetupError> {
        Self::with_target(
            chain_id, epoch, pool, roster, dealers, slots, privacy, masks, 0.0,
        )
    }

    /// A rank-5 quantum-parity pool (`>= 150` quantum Core-SVP bits, ML-KEM-768
    /// parity) with the full `2f` collusion threshold and [`MASKS`] passes.
    pub fn new_k5(
        chain_id: u64,
        epoch: u64,
        pool: u32,
        roster: Vec<VerifyKey>,
        dealers: Vec<Seat>,
        slots: Vec<Slot>,
    ) -> Result<Self, SetupError> {
        let full = 2 * (roster.len().saturating_sub(1) / 3);
        Self::with_rank(
            Rank::K5,
            chain_id,
            epoch,
            pool,
            roster,
            dealers,
            slots,
            full,
            MASKS,
        )
    }

    /// Build a pool setup for module rank `rank` ([`Rank::K4`] or [`Rank::K5`]).
    #[allow(clippy::too_many_arguments)]
    pub fn with_rank(
        rank: Rank,
        chain_id: u64,
        epoch: u64,
        pool: u32,
        roster: Vec<VerifyKey>,
        dealers: Vec<Seat>,
        slots: Vec<Slot>,
        privacy: usize,
        masks: usize,
    ) -> Result<Self, SetupError> {
        Self::with_rank_target(
            rank,
            chain_id,
            epoch,
            pool,
            roster,
            dealers,
            slots,
            privacy,
            masks,
            rank.target_bits(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn with_target(
        chain_id: u64,
        epoch: u64,
        pool: u32,
        roster: Vec<VerifyKey>,
        dealers: Vec<Seat>,
        slots: Vec<Slot>,
        privacy: usize,
        masks: usize,
        target: f64,
    ) -> Result<Self, SetupError> {
        Self::with_rank_target(
            Rank::K4,
            chain_id,
            epoch,
            pool,
            roster,
            dealers,
            slots,
            privacy,
            masks,
            target,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn with_rank_target(
        rank: Rank,
        chain_id: u64,
        epoch: u64,
        pool: u32,
        roster: Vec<VerifyKey>,
        dealers: Vec<Seat>,
        slots: Vec<Slot>,
        privacy: usize,
        masks: usize,
        target: f64,
    ) -> Result<Self, SetupError> {
        let Some(bits) = rank.admitted_bits(masks) else {
            return Err(SetupError::Masks);
        };
        if bits < target {
            return Err(SetupError::UnderTarget { masks });
        }
        let n = roster.len();
        if !(4..=1 << 14).contains(&n) {
            return Err(SetupError::Roster);
        }
        let f = (n - 1) / 3;
        if dealers.is_empty()
            || dealers.windows(2).any(|w| w[0] >= w[1])
            || dealers.iter().any(|&s| s as usize >= n)
        {
            return Err(SetupError::Dealers);
        }
        if dealers.len() <= f {
            return Err(SetupError::NoHonestDealer);
        }
        let have = privacy_threshold(n, dealers.len());
        if have < privacy {
            return Err(SetupError::Privacy {
                have,
                asked: privacy,
            });
        }
        let mut sorted = slots.clone();
        sorted.sort();
        if slots.is_empty()
            || slots.len() > (1usize << 31) - 1
            || sorted.windows(2).any(|w| w[0] == w[1])
            || slots
                .iter()
                .any(|s| s.chain_id != chain_id || s.epoch != epoch)
        {
            return Err(SetupError::Slots);
        }
        if ACCEPT_MARGIN * rank.projection_budget(dealers.len(), f) > AGG2 as f64 {
            return Err(SetupError::Inflation);
        }
        let mut h = vec![];
        h.extend(chain_id.to_le_bytes());
        h.extend(epoch.to_le_bytes());
        h.extend(pool.to_le_bytes());
        h.extend((n as u32).to_le_bytes());
        h.extend((masks as u32).to_le_bytes());
        h.extend((dealers.len() as u32).to_le_bytes());
        for d in &dealers {
            h.extend(d.to_le_bytes());
        }
        h.extend((slots.len() as u32).to_le_bytes());
        for s in &slots {
            h.extend(s.encode());
        }
        for k in &roster {
            h.extend(keccak(&[&k.bytes()]));
        }
        let domain_tag: &[u8] = match rank {
            Rank::K4 => b"pqtr/tske/v1/setup",
            Rank::K5 => b"pqtr/tske/v1/setup/k5",
        };
        let id = keccak(&[domain_tag, &h]);
        Ok(Self {
            rank,
            chain_id,
            epoch,
            pool,
            n,
            f,
            d: 2 * f,
            privacy: have,
            masks,
            dealers,
            matrices: slots
                .iter()
                .map(|s| crate::dkg::slot_matrix_rank(s, rank.k()))
                .collect(),
            slots,
            roster,
            domain: Domain::new(n),
            id,
        })
    }

    pub const fn k(&self) -> usize {
        self.rank.k()
    }

    pub const fn kn(&self) -> usize {
        self.rank.kn()
    }

    pub const fn ev2(&self) -> u64 {
        self.rank.ev2()
    }

    pub const fn bv2(&self) -> u64 {
        self.rank.bv2()
    }

    pub const fn off_e(&self) -> usize {
        self.kn()
    }

    pub const fn off_y0(&self) -> usize {
        2 * self.kn()
    }

    pub const fn off_mu(&self) -> usize {
        self.off_y0() + ROWS
    }

    pub const fn off_z(&self) -> usize {
        self.off_mu() + FP
    }

    pub const fn slot_base(&self) -> usize {
        self.off_z() + FP
    }

    pub fn is_dealer(&self, seat: Seat) -> bool {
        self.dealers.binary_search(&seat).is_ok()
    }

    /// Number of field elements one dealer sends one receiver.
    pub fn coords(&self) -> usize {
        self.slots.len() * self.slot_coords()
    }

    /// Coordinates a dealer shares per slot.
    pub fn slot_coords(&self) -> usize {
        self.slot_base() + (self.masks - 1) * ROWS
    }

    /// Within a slot, the projection mask of `pass`.
    pub fn off_y(&self, pass: usize) -> usize {
        match pass {
            0 => self.off_y0(),
            _ => self.slot_base() + (pass - 1) * ROWS,
        }
    }

    /// Slots of this pool that belong to `round`.
    pub fn slots_of_round(&self, round: u64) -> impl Iterator<Item = (usize, &Slot)> {
        self.slots
            .iter()
            .enumerate()
            .filter(move |(_, s)| s.round == round)
    }
}

/// Dealer committee drawn from a seed: a partial Fisher-Yates shuffle of the
/// seats. A committee of fewer than 2f+1 seats lowers the pool's collusion
/// threshold to its size less one ([privacy_threshold]), and the committee is
/// public, so drawing it at random protects only against a coalition that
/// was fixed before the seed. [Setup] refuses committees of f or fewer.
pub fn sample_dealers(seed: &Hash, n: usize, count: usize) -> Vec<Seat> {
    let mut seats: Vec<Seat> = (0..n as Seat).collect();
    let mut x = crate::field::Xof::new(&[b"pqtr/tske/v1/dealers", seed]);
    for i in 0..count.min(n) {
        let j = i + (x.below((n - i) as u64) as usize);
        seats.swap(i, j);
    }
    let mut out = seats[..count.min(n)].to_vec();
    out.sort();
    out
}
