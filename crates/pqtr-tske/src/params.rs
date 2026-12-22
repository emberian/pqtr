//! One parameter set. The derivation is `research/params.py`; its output is
//! `research/params.out`, which lists hand Core-SVP formulas (primal only)
//! beside lattice-estimator figures that include the dual-hybrid attack.
use crate::shamir::Domain;
use crate::sig::VerifyKey;
use pqtr_core::{Hash, Slot, keccak};

pub type Seat = u16;

/// Ring degree: R_q = Z_q[X]/(X^256 + 1).
pub const N: usize = 256;
/// Module rank.
pub const K: usize = 4;
/// 737281 = 45 * 2^14 + 1: NTT-friendly for the ring (512 | q-1) and for
/// share domains of up to 2^14 seats. The smallest such prime that carries
/// 33 aligned contributions of norm BETA_D beside 67 honest ones.
pub const Q: u32 = 737_281;
pub const Q_BITS: u32 = 20;
/// Rows of the shortness projection (ENP24 section 6 uses 256).
pub const ROWS: usize = 256;
/// Width of a linear fingerprint over Z_q: soundness q^-8 < 2^-154 per attempt.
pub const FP: usize = 8;
/// Centered-binomial parameter of honest dealer secrets and of sender coins
/// (standard deviation 1).
pub const ETA: usize = 2;
/// Centered-binomial parameter of the projection mask (standard deviation
/// 40). The mask width sets how much of (s_i, e_i) the published projection
/// leaks, and through BV2 and BETA_D how large q must be.
pub const ETA_Y: usize = 3200;
/// A dealing is accepted iff the squared norm of v = R x + y is at most this:
/// 1.2 * ROWS * (2KN/2 + ETA_Y/2), rounded down.
pub const BV2: u64 = 806_092;
/// Norm bound on one accepted contribution (s_i, e_i): 2 sqrt(BV2) / sqrt(26),
/// rounded up.
pub const BETA_D: f64 = 352.2;
/// Honest contributions summed over h dealers have norm at most
/// HONEST_SLACK * sqrt(h * 2KN).
pub const HONEST_SLACK: f64 = 1.2;
/// Largest key norm ||(s, e)|| for which decryption fails with probability at
/// most 2^-128 at this q with v compressed to DV bits, rounded down.
pub const NOISE_CAP: f64 = 12_538.0;
/// Bits kept per coefficient of the ciphertext component v.
pub const DV: u32 = 5;

pub const KN: usize = K * N;
/// Coordinates a dealer shares per slot: s, e, the projection mask y, the
/// release-fingerprint mask mu and the degree-test mask z.
pub const OFF_S: usize = 0;
pub const OFF_E: usize = KN;
pub const OFF_Y: usize = 2 * KN;
pub const OFF_MU: usize = OFF_Y + ROWS;
pub const OFF_Z: usize = OFF_MU + FP;
pub const SLOT_COORDS: usize = OFF_Z + FP;

/// A slot with this outcome is released when its round decides anything.
pub const OUTCOME_ANY: u32 = u32::MAX;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SetupError {
    Roster,
    Dealers,
    Slots,
    /// Aligned corrupt dealers could push the key norm past NOISE_CAP.
    Inflation,
    /// f or fewer dealers: the Byzantine seats could be all of them, and
    /// between them the dealers know every key of the pool.
    NoHonestDealer,
    /// The dealer set protects against `have` colluders, fewer than `asked`.
    Privacy {
        have: usize,
        asked: usize,
    },
}

/// Public description of one pool generation. Everything a validator needs to
/// interpret the board.
pub struct Setup {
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
    pub dealers: Vec<Seat>,
    pub slots: Vec<Slot>,
    pub roster: Vec<VerifyKey>,
    pub domain: Domain,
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

/// Worst-case norm of the summed key (s, e) when up to f of `dealers`
/// contributions are adversarial and aligned. No dealer is assumed honest:
/// with f or fewer dealers the worst case is all of them.
pub fn inflation_bound(dealers: usize, f: usize) -> f64 {
    let bad = f.min(dealers);
    (0..=bad)
        .map(|b| HONEST_SLACK * (((dealers - b) * 2 * KN) as f64).sqrt() + b as f64 * BETA_D)
        .fold(0.0, f64::max)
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
            || slots.len() > u32::MAX as usize
            || sorted.windows(2).any(|w| w[0] == w[1])
            || slots
                .iter()
                .any(|s| s.chain_id != chain_id || s.epoch != epoch)
        {
            return Err(SetupError::Slots);
        }
        if inflation_bound(dealers.len(), f) > NOISE_CAP {
            return Err(SetupError::Inflation);
        }
        let mut h = vec![];
        h.extend(chain_id.to_le_bytes());
        h.extend(epoch.to_le_bytes());
        h.extend(pool.to_le_bytes());
        h.extend((n as u32).to_le_bytes());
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
        let id = keccak(&[b"pqtr/tske/v1/setup", &h]);
        Ok(Self {
            chain_id,
            epoch,
            pool,
            n,
            f,
            d: 2 * f,
            privacy: have,
            dealers,
            slots,
            roster,
            domain: Domain::new(n),
            id,
        })
    }

    pub fn is_dealer(&self, seat: Seat) -> bool {
        self.dealers.binary_search(&seat).is_ok()
    }

    /// Number of field elements one dealer sends one receiver.
    pub fn coords(&self) -> usize {
        self.slots.len() * SLOT_COORDS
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
