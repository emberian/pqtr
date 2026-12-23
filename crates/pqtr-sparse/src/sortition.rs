//! Exact Binomial and Hypergeometric cohort parameterization (`1 - 2^-128`) and post-quantum
//! verifiable sortition in two regimes:
//!
//! 1. **One-shot erasing sortition** ([`YosoErasingVoter`]): a forward-secure hash-chain indexed
//!    VRF with one WOTS+C ticket key per batch, bound into the validator's registered Merkle root.
//!    A winning dealer builds its dealing, signs the header, and ratchets its state before
//!    transmitting.
//! 2. **Anonymous-roster zero-erasure sortition** ([`AnonTicketSecret`], [`ShuffledTicketBoard`],
//!    [`AnonDealerCredential`]): every validator generates its own ticket secret and submits only
//!    the 32-byte ticket leaf, privately, to a threshold shuffle. The shuffle's public output is
//!    the board; nobody but the owner can link a board slot to a seat, and no party ever holds
//!    another validator's ticket secret. A ticket proves membership and a sortition win without
//!    naming the seat.
//!
//! **Which tickets form the cohort** is decided by a [`RankedCut`]: tickets are totally ordered by
//! sortition value, a cut is the lowest-ranked tickets a proposer assembles, and every validator
//! applies one rule before voting for it ([`TicketView::vote_on`]): *reject a cut that omits a
//! ticket I have seen ranking below one of its members*. A cut carrying `2f + 1` votes therefore
//! contains every disseminated honest ticket below its highest member, so a proposer cannot keep
//! its own tickets and drop lower honest ones. The cohort then contains every honest seat among
//! the `m_qual_min` lowest-ranked seats, a uniformly random `m_qual_min`-subset of the committee,
//! and the chance that all of those are corrupt is `C(f, m) / C(n, m) <= 3^-m`: `m_qual_min = 81`
//! gives `2^-128` at every `n`, against a censoring proposer, with expected cohort about 390.
//! (`PanZk.Bushel.SparseDealing`: `certified_cut_rank_closed`,
//! `rank_prefix_cut_contains_lowest_honest`, `rank_closed_cut_128bit_survivor`.)
//!
//! When honest tickets are not disseminated before the vote (an asynchronous dealing window) the
//! rule gives nothing and the proposer picks freely; [`cohort_params_censored_leader`] sizes the
//! cohort for that case (`m_qual_min = 1,389`, expected cohort 2,888 at `n = 100,000`).

use crate::{SparseError, SparseSeat};
use pqtr_core::{
    Hash, keccak,
    merkle::{Path, Tree},
    shake256,
};
use pqtr_sched::{OneTimeKey, OneTimeSignature, Winternitz};
use std::collections::{BTreeMap, BTreeSet};
use zeroize::{Zeroize, Zeroizing};

// ---- Certified mode-anchored ScaledF64 (m * 2^e) exact tail engine ----

#[derive(Clone, Copy, Debug, PartialEq)]
struct ScaledF64 {
    /// `0.0` for exact zero, otherwise normalized in `[0.5, 1.0)`.
    m: f64,
    e: i64,
}

impl ScaledF64 {
    const ZERO: Self = Self {
        m: 0.0,
        e: i64::MIN / 4,
    };
    const ONE: Self = Self { m: 0.5, e: 1 };

    #[inline]
    fn from_raw(mut x: f64, mut e: i64) -> Self {
        if x <= 0.0 || !x.is_finite() {
            return Self::ZERO;
        }
        let mut bits = x.to_bits();
        if ((bits >> 52) & 0x7ff) == 0 {
            // Subnormal: shift into normal range without precision loss.
            x *= (1u64 << 54) as f64;
            e -= 54;
            bits = x.to_bits();
        }
        let biased = ((bits >> 52) & 0x7ff) as i64;
        let norm_bits = (bits & 0x000f_ffff_ffff_ffff) | (1022u64 << 52);
        Self {
            m: f64::from_bits(norm_bits),
            e: e + (biased - 1022),
        }
    }

    #[inline]
    fn from_f64(x: f64) -> Self {
        Self::from_raw(x, 0)
    }

    #[inline]
    fn is_zero(self) -> bool {
        self.m == 0.0
    }

    #[inline]
    fn mul(self, rhs: Self) -> Self {
        if self.is_zero() || rhs.is_zero() {
            return Self::ZERO;
        }
        Self::from_raw(self.m * rhs.m, self.e + rhs.e)
    }

    #[inline]
    fn div(self, rhs: Self) -> Self {
        debug_assert!(!rhs.is_zero());
        if self.is_zero() {
            return Self::ZERO;
        }
        Self::from_raw(self.m / rhs.m, self.e - rhs.e)
    }

    #[inline]
    fn mul_f64(self, x: f64) -> Self {
        self.mul(Self::from_f64(x))
    }

    #[inline]
    fn div_f64(self, x: f64) -> Self {
        self.div(Self::from_f64(x))
    }

    #[inline]
    fn add(self, rhs: Self) -> Self {
        if self.is_zero() {
            return rhs;
        }
        if rhs.is_zero() {
            return self;
        }
        let (hi, lo) = if self.e >= rhs.e {
            (self, rhs)
        } else {
            (rhs, self)
        };
        let diff = hi.e - lo.e;
        if diff > 64 {
            return hi;
        }
        let scale = f64::from_bits(((1023 - diff) as u64) << 52);
        Self::from_raw(hi.m + lo.m * scale, hi.e)
    }

    #[inline]
    fn log2(self) -> f64 {
        if self.is_zero() {
            f64::NEG_INFINITY
        } else {
            self.m.log2() + (self.e as f64)
        }
    }
}

/// Certified upper bound on `log2 Pr[Hypergeom(total, marked, draws) <= max_marked]`.
///
/// `Hypergeom(total, marked, draws)` counts how many `marked` items appear in `draws`
/// sampled without replacement from `total` items. Returns `f64::NEG_INFINITY` when the
/// event is impossible (`max_marked < draws.saturating_sub(total - marked)`).
pub fn log2_hypergeom_lower_le(total: u64, marked: u64, draws: u64, max_marked: u64) -> f64 {
    assert!(marked <= total && draws <= total);
    let i_min = draws.saturating_sub(total - marked);
    let i_max = marked.min(draws);
    if max_marked < i_min {
        return f64::NEG_INFINITY;
    }
    if max_marked >= i_max {
        return 0.0;
    }
    let mode_raw = (((draws as u128 + 1) * (marked as u128 + 1)) / (total as u128 + 2)) as u64;
    let i_mode = mode_raw.clamp(i_min, i_max);

    let mut z = ScaledF64::ONE;
    let mut tail = if i_mode <= max_marked {
        ScaledF64::ONE
    } else {
        ScaledF64::ZERO
    };
    let mut steps = 0u64;

    // Walk downward from mode to i_min.
    let mut cur = ScaledF64::ONE;
    for i in (i_min + 1..=i_mode).rev() {
        let next_i = i - 1;
        let unmarked_rem = (total as u128 - marked as u128) + (i as u128) - (draws as u128);
        let r_down =
            (i as f64 / (marked - next_i) as f64) * (unmarked_rem as f64 / (draws - next_i) as f64);
        cur = cur
            .mul_f64(i as f64)
            .mul_f64(unmarked_rem as f64)
            .div_f64((marked - next_i) as f64)
            .div_f64((draws - next_i) as f64);
        steps += 1;
        z = z.add(cur);
        if next_i <= max_marked {
            tail = tail.add(cur);
            if next_i > i_min && r_down < 0.75 && cur.e < tail.e - 100 {
                // r_down strictly decreases as i decreases below i_mode: add conservative
                // geometric upper bound on the remaining lower tail to numerator only.
                let rem = cur.mul_f64(r_down / (1.0 - r_down));
                tail = tail.add(rem);
                break;
            }
        }
    }

    // Walk upward from mode to i_max.
    let mut cur = ScaledF64::ONE;
    for i in i_mode..i_max {
        let next_i = i + 1;
        let unmarked_rem = (total as u128 - marked as u128) + (next_i as u128) - (draws as u128);
        cur = cur
            .mul_f64((marked - i) as f64)
            .mul_f64((draws - i) as f64)
            .div_f64(next_i as f64)
            .div_f64(unmarked_rem as f64);
        steps += 1;
        if next_i <= max_marked {
            tail = tail.add(cur);
            z = z.add(cur);
        } else if cur.e >= -120 {
            // Dropping tiny terms > max_marked only underestimates Z, keeping tail / Z conservative.
            z = z.add(cur);
        } else {
            break;
        }
    }

    if tail.is_zero() {
        return f64::NEG_INFINITY;
    }
    let ulp_guard = 1.0 + 16.0 * (steps as f64 + 1.0) * f64::EPSILON;
    (tail.div(z).mul_f64(ulp_guard)).log2().min(0.0)
}

/// Certified upper bound on `log2 Pr[Hypergeom(total, marked, draws) >= min_marked]`.
///
/// By complement symmetry, drawing `>= min_marked` marked items equals drawing
/// `<= draws - min_marked` unmarked items from `(total, total - marked, draws)`.
pub fn log2_hypergeom_upper_ge(total: u64, marked: u64, draws: u64, min_marked: u64) -> f64 {
    assert!(marked <= total && draws <= total);
    if min_marked == 0 {
        return 0.0;
    }
    let i_max = marked.min(draws);
    if min_marked > i_max {
        return f64::NEG_INFINITY;
    }
    log2_hypergeom_lower_le(total, total - marked, draws, draws - min_marked)
}

/// Certified upper bound on `log2 Pr[Binomial(trials, p) < min_successes]`.
pub fn log2_binomial_lower_lt(trials: u64, p: f64, min_successes: u64) -> f64 {
    assert!((0.0..=1.0).contains(&p));
    if min_successes == 0 {
        return f64::NEG_INFINITY;
    }
    if min_successes > trials {
        return 0.0;
    }
    if p <= 0.0 {
        return 0.0;
    }
    if p >= 1.0 {
        return f64::NEG_INFINITY;
    }

    let max_k = min_successes - 1;
    let i_mode = (((trials as f64) + 1.0) * p)
        .floor()
        .clamp(0.0, trials as f64) as u64;
    let odds = p / (1.0 - p);
    let inv_odds = (1.0 - p) / p;

    let mut z = ScaledF64::ONE;
    let mut tail = if i_mode <= max_k {
        ScaledF64::ONE
    } else {
        ScaledF64::ZERO
    };
    let mut steps = 0u64;

    // Walk downward from mode.
    let mut cur = ScaledF64::ONE;
    for i in (1..=i_mode).rev() {
        let next_i = i - 1;
        let r_down = (i as f64 / (trials - next_i) as f64) * inv_odds;
        cur = cur.mul_f64(r_down);
        steps += 1;
        if next_i <= max_k {
            tail = tail.add(cur);
            z = z.add(cur);
            if next_i > 0 && r_down < 0.75 && cur.e < tail.e - 100 {
                // Bound remaining geometric lower tail conservatively in numerator only.
                let rem = cur.mul_f64(r_down / (1.0 - r_down));
                tail = tail.add(rem);
                break;
            }
        } else {
            z = z.add(cur);
        }
    }

    // Walk upward from mode.
    let mut cur = ScaledF64::ONE;
    for i in i_mode..trials {
        let next_i = i + 1;
        let r_up = ((trials - i) as f64 / next_i as f64) * odds;
        cur = cur.mul_f64(r_up);
        steps += 1;
        if next_i <= max_k {
            tail = tail.add(cur);
            z = z.add(cur);
        } else if cur.e >= -120 {
            z = z.add(cur);
        } else {
            break;
        }
    }

    if tail.is_zero() {
        return f64::NEG_INFINITY;
    }
    let ulp_guard = 1.0 + 16.0 * (steps as f64 + 1.0) * f64::EPSILON;
    (tail.div(z).mul_f64(ulp_guard)).log2().min(0.0)
}

/// Certified upper bound on `log2 Pr[Binomial(trials, p) > max_successes]`.
///
/// Uses complement symmetry `Pr[Bin(N, p) > k] = Pr[Bin(N, 1 - p) < N - k]`.
pub fn log2_binomial_upper_gt(trials: u64, p: f64, max_successes: u64) -> f64 {
    assert!((0.0..=1.0).contains(&p));
    if max_successes >= trials {
        return f64::NEG_INFINITY;
    }
    log2_binomial_lower_lt(trials, 1.0 - p, trials - max_successes)
}

// ---- Cohort Parameterizers ----

/// Demonstrates why naive public non-erasing sortition of size `m_deal` fails against
/// an adaptive adversary with budget `f`: whenever `f >= m_deal` (e.g., `m_deal = 420`
/// and `f = 33,333` at `n = 100,000`), the adversary can observe the public cohort and
/// corrupt *every* dealer in `Qual` (`0` uncorrupted dealers remain).
#[inline]
pub const fn public_non_erasing_adaptive_broken(n: usize, f: usize, m_deal: usize) -> bool {
    let _ = n;
    f >= m_deal
}

/// Exact cohort parameters for sparse self-selected one-shot dealing at `(n, f)` and
/// statistical security `1 - 2^-target_sec_bits`.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct CohortParams {
    pub n: usize,
    pub f: usize,
    /// Minimum forever-uncorrupted honest dealers guaranteed inside `Qual`.
    pub r_min: usize,
    pub target_sec_bits: u32,
    /// Per-seat sortition win probability `p_sort in (0, 1]`.
    pub p_sort: f64,
    /// Exact 128-bit ticket threshold (`u128::MAX` when `p_sort == 1.0`).
    pub threshold_u128: u128,
    /// Expected total winning dealers `n * p_sort`.
    pub expected_dealers: f64,
    /// Expected honest winning dealers `(n - f) * p_sort`.
    pub expected_honest_dealers: f64,
    /// Minimum qualified dealings `|Qual| >= m_qual_min` accepted by the ceremony.
    pub m_qual_min: usize,
    /// Largest cohort a cut may carry. All `n` seats win at most this often except with
    /// probability `2^log2_cap_overflow_fail`, so the cap never drops a dealer in practice, and
    /// every norm bound of the ceremony is sized from it once, at parameter time.
    pub m_qual_max: usize,
    /// `log2 Pr[Bin(n, p_sort) > m_qual_max]`.
    pub log2_cap_overflow_fail: f64,
    /// `log2 Pr[Bin(n - f, p_sort) < m_qual_min]` (stall under adaptive corrupt silence).
    pub log2_completeness_fail: f64,
    /// `log2 Pr[Hypergeom(n, n - f, m_qual_min) < r_min]` (post-transcript adaptive secrecy).
    pub log2_hypergeom_secrecy_fail: f64,
    /// `log2 Pr[Bin(n - f, p_sort) < r_min]` (Theorem 1 BFT-union adaptive secrecy across all `f = f_pre + f_post`).
    pub log2_bft_union_secrecy_fail: f64,
}

/// Parameterize `(p_sort, m_qual_min)` for `r_min = 1` forever-uncorrupted honest dealer
/// (sufficient for Lemma X sum-only Module-LWE key/pool ceremonies and sum-extracted sharings).
pub fn cohort_params(
    n: usize,
    f: usize,
    target_sec_bits: u32,
) -> Result<CohortParams, SparseError> {
    cohort_params_with_r_min(n, f, 1, target_sec_bits)
}

/// Smallest `cap >= floor` with `Pr[Bin(n, p) > cap] <= 2^target`, and that probability's `log2`.
fn dealer_cap(n: usize, p: f64, floor: usize, target: f64) -> (usize, f64) {
    let (mut lo, mut hi) = (floor.min(n), n);
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        if log2_binomial_upper_gt(n as u64, p, mid as u64) <= target {
            hi = mid;
        } else {
            lo = mid + 1;
        }
    }
    (lo, log2_binomial_upper_gt(n as u64, p, lo as u64))
}

fn p_to_threshold_u128(p: f64) -> u128 {
    if p >= 1.0 {
        u128::MAX
    } else if p <= 0.0 {
        0
    } else {
        let two64 = (1u128 << 64) as f64;
        let hi = (p * two64).floor();
        let rem = (p * two64 - hi) * two64;
        ((hi as u128) << 64).saturating_add(rem.floor() as u128)
    }
}

/// Parameterize `(p_sort, m_qual_min)` guaranteeing `>= r_min` forever-uncorrupted honest
/// dealers in `Qual` with probability `>= 1 - 2^-target_sec_bits` under both:
/// - **Theorem 1 (`UncensoredBftUnion`)** across every pre/post adaptive split `f = f_pre + f_post`, and
/// - **Post-Transcript Hypergeometric Cohort Secrecy** `Hypergeom(n, n - f, m_qual_min) >= r_min`,
///   while ensuring **Zero Permanent Stall** under 100% corrupt silence (`Bin(n - f, p_sort) >= m_qual_min`).
pub fn cohort_params_with_r_min(
    n: usize,
    f: usize,
    r_min: usize,
    target_sec_bits: u32,
) -> Result<CohortParams, SparseError> {
    if n < 4 || 3 * f + 1 > n || r_min == 0 {
        return Err(SparseError::InvalidCommittee);
    }
    if target_sec_bits == 0 || target_sec_bits > 512 {
        return Err(SparseError::InvalidSecurityTarget);
    }
    let hon = n - f;
    if r_min > hon {
        return Err(SparseError::InvalidCommittee);
    }
    let target = -(target_sec_bits as f64);

    // 1. Smallest m_qual_min in r_min..=hon with log2 Pr[Hypergeom(n, hon, m_qual_min) < r_min] <= -target_sec_bits.
    // Monotone non-increasing in m_qual_min (drawing more seats without replacement never reduces marked count).
    let mut lo_m = r_min;
    let mut hi_m = hon;
    while lo_m < hi_m {
        let mid = lo_m + (hi_m - lo_m) / 2;
        if log2_hypergeom_lower_le(n as u64, hon as u64, mid as u64, (r_min - 1) as u64) <= target {
            hi_m = mid;
        } else {
            lo_m = mid + 1;
        }
    }
    let m_qual_min = lo_m;
    let hg_fail =
        log2_hypergeom_lower_le(n as u64, hon as u64, m_qual_min as u64, (r_min - 1) as u64);

    // 2. Smallest p_sort in (0, 1] such that log2 Pr[Bin(hon, p_sort) < m_qual_min] <= -target_sec_bits.
    let mut lo_p = (m_qual_min as f64 / hon as f64).min(1.0);
    let mut hi_p = 1.0f64;
    for _ in 0..64 {
        let mid = 0.5 * (lo_p + hi_p);
        if log2_binomial_lower_lt(hon as u64, mid, m_qual_min as u64) <= target {
            hi_p = mid;
        } else {
            lo_p = mid;
        }
    }
    let p_sort = hi_p;
    let comp_fail = log2_binomial_lower_lt(hon as u64, p_sort, m_qual_min as u64);
    let union_fail = log2_binomial_lower_lt(hon as u64, p_sort, r_min as u64);
    let (m_qual_max, cap_fail) = dealer_cap(n, p_sort, m_qual_min, target);

    Ok(CohortParams {
        n,
        f,
        r_min,
        target_sec_bits,
        p_sort,
        threshold_u128: p_to_threshold_u128(p_sort),
        expected_dealers: (n as f64) * p_sort,
        expected_honest_dealers: (hon as f64) * p_sort,
        m_qual_min,
        m_qual_max,
        log2_cap_overflow_fail: cap_fail,
        log2_completeness_fail: comp_fail,
        log2_hypergeom_secrecy_fail: hg_fail,
        log2_bft_union_secrecy_fail: union_fail,
    })
}

/// Cohort sizing for an asynchronous dealing window, where the rank-prefix rule of
/// [`TicketView::vote_on`] gives nothing because honest tickets may not have reached the voters:
/// a malicious proposer can then censor honest dealings down to `m_qual_min` while packing all
/// `M_cor ~ Bin(f, p_sort)` pre-corrupted winners into `Qual`. Enforces BOTH `Pr[Bin(n - f, p_sort) < m_qual_min] <= 2^-sec` AND
/// `Pr[Bin(f, p_sort) > m_qual_min - r_min] <= 2^-sec` (plus post-transcript Hypergeometric security).
pub fn cohort_params_censored_leader(
    n: usize,
    f: usize,
    r_min: usize,
    target_sec_bits: u32,
) -> Result<CohortParams, SparseError> {
    let vand = vandermonde_cohort_params(n, f, r_min, target_sec_bits)?;
    let hon = n - f;
    let hg_fail = log2_hypergeom_lower_le(
        n as u64,
        hon as u64,
        vand.m_qual_min as u64,
        (r_min - 1) as u64,
    );
    let union_fail = log2_binomial_lower_lt(hon as u64, vand.p_sort, r_min as u64);
    let (m_qual_max, cap_fail) =
        dealer_cap(n, vand.p_sort, vand.m_qual_min, -(target_sec_bits as f64));
    Ok(CohortParams {
        n,
        f,
        r_min,
        target_sec_bits,
        p_sort: vand.p_sort,
        threshold_u128: vand.threshold_u128,
        expected_dealers: vand.expected_dealers,
        expected_honest_dealers: (hon as f64) * vand.p_sort,
        m_qual_min: vand.m_qual_min,
        m_qual_max,
        log2_cap_overflow_fail: cap_fail,
        log2_completeness_fail: vand.log2_completeness_fail,
        log2_hypergeom_secrecy_fail: hg_fail.max(vand.log2_corrupt_overflow_fail),
        log2_bft_union_secrecy_fail: union_fail,
    })
}

/// Parameters for Vandermonde multi-output randomness extraction (`k_extract = |Qual| - t_corrupt_max`)
/// in sparse packed ML-KEM key generation (`pqtr-mpc`).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct VandermondeCohortParams {
    pub n: usize,
    pub f: usize,
    pub target_sec_bits: u32,
    pub p_sort: f64,
    pub threshold_u128: u128,
    pub expected_dealers: f64,
    /// Upper bound `t_D` on corrupt winners in `Qual` (`Pr[Bin(f, p_sort) > t_D] <= 2^-sec`).
    pub t_corrupt_max: usize,
    /// Minimum qualified count (`>= t_corrupt_max + min_yield`) guaranteed even if all `f` corrupt stay silent.
    pub m_qual_min: usize,
    /// Guaranteed extracted sharings per round under 100% corrupt silence (`m_qual_min - t_corrupt_max`).
    pub worst_case_yield: usize,
    /// Expected extracted sharings per round when all winners post (`expected_dealers - t_corrupt_max`).
    pub expected_yield: f64,
    pub log2_corrupt_overflow_fail: f64,
    pub log2_completeness_fail: f64,
}

/// Compute exact `(p_sort, t_corrupt_max, m_qual_min)` for Vandermonde extraction with guaranteed
/// positive yield `>= min_yield` under 100% corrupt silence at `1 - 2^-target_sec_bits`.
pub fn vandermonde_cohort_params(
    n: usize,
    f: usize,
    min_yield: usize,
    target_sec_bits: u32,
) -> Result<VandermondeCohortParams, SparseError> {
    if n < 4 || 3 * f + 1 > n || min_yield == 0 {
        return Err(SparseError::InvalidCommittee);
    }
    if target_sec_bits == 0 || target_sec_bits > 512 {
        return Err(SparseError::InvalidSecurityTarget);
    }
    let hon = n - f;
    if hon.saturating_sub(f) < min_yield {
        return Err(SparseError::InvalidCommittee);
    }
    let target = -(target_sec_bits as f64);

    let feasible = |p: f64| -> Option<(usize, usize, f64, f64)> {
        // Find smallest t_d in 0..=f with log2_binomial_upper_gt(f, p, t_d) <= target.
        let mut lo = 0usize;
        let mut hi = f;
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            if log2_binomial_upper_gt(f as u64, p, mid as u64) <= target {
                hi = mid;
            } else {
                lo = mid + 1;
            }
        }
        let t_d = lo;
        let m_min = t_d + min_yield;
        if m_min > hon {
            return None;
        }
        let comp = log2_binomial_lower_lt(hon as u64, p, m_min as u64);
        if comp <= target {
            let corr = log2_binomial_upper_gt(f as u64, p, t_d as u64);
            Some((t_d, m_min, corr, comp))
        } else {
            None
        }
    };

    let mut lo_p = (min_yield as f64 / hon as f64).min(1.0);
    let mut hi_p = 1.0f64;
    for _ in 0..60 {
        let mid = 0.5 * (lo_p + hi_p);
        if feasible(mid).is_some() {
            hi_p = mid;
        } else {
            lo_p = mid;
        }
    }
    let p_sort = hi_p;
    let (t_d, m_min, corr_fail, comp_fail) =
        feasible(p_sort).ok_or(SparseError::InvalidCommittee)?;

    Ok(VandermondeCohortParams {
        n,
        f,
        target_sec_bits,
        p_sort,
        threshold_u128: p_to_threshold_u128(p_sort),
        expected_dealers: (n as f64) * p_sort,
        t_corrupt_max: t_d,
        m_qual_min: m_min,
        worst_case_yield: m_min - t_d,
        expected_yield: ((n as f64) * p_sort - t_d as f64).max(min_yield as f64),
        log2_corrupt_overflow_fail: corr_fail,
        log2_completeness_fail: comp_fail,
    })
}

impl VandermondeCohortParams {
    /// The ticket and cut parameters of a ceremony sized by these extraction parameters.
    pub fn ticket_params(&self) -> CohortParams {
        let hon = self.n - self.f;
        let target = -(self.target_sec_bits as f64);
        let (m_qual_max, cap_fail) = dealer_cap(self.n, self.p_sort, self.m_qual_min, target);
        CohortParams {
            n: self.n,
            f: self.f,
            r_min: self.worst_case_yield,
            target_sec_bits: self.target_sec_bits,
            p_sort: self.p_sort,
            threshold_u128: self.threshold_u128,
            expected_dealers: self.expected_dealers,
            expected_honest_dealers: (hon as f64) * self.p_sort,
            m_qual_min: self.m_qual_min,
            m_qual_max,
            log2_cap_overflow_fail: cap_fail,
            log2_completeness_fail: self.log2_completeness_fail,
            log2_hypergeom_secrecy_fail: self.log2_corrupt_overflow_fail,
            log2_bft_union_secrecy_fail: log2_binomial_lower_lt(
                hon as u64,
                self.p_sort,
                self.worst_case_yield as u64,
            ),
        }
    }
}

// ---- One-time ticket keys (WOTS+C, w = 16) and the sortition win test ----

/// Winternitz parameter of every sortition ticket key: `w = 16`, 48 chains, no checksum chains.
pub const TICKET_OTS: Winternitz = Winternitz::W16;

/// Wire size of one ticket signature: `1,184` bytes.
pub const TICKET_SIG_BYTES: usize = TICKET_OTS.signature_len();

/// Wire size of an [`AnonSignedTicket`] whose roster tree has `merkle_depth` levels.
pub const fn anon_ticket_wire_bytes(merkle_depth: usize) -> usize {
    4 + 4 + 32 + 32 + 4 + 32 * merkle_depth + TICKET_SIG_BYTES
}

fn ticket_key(seed: &Hash) -> OneTimeKey {
    OneTimeKey::with_parameter(Zeroizing::new(*seed), TICKET_OTS)
}

fn ticket_sig_ok(sig: &OneTimeSignature, holder: &Hash, stmt: &Hash) -> bool {
    sig.w == TICKET_OTS && sig.verify(holder, stmt)
}

/// Evaluate whether a 32-byte sortition hash wins under a 128-bit threshold.
#[inline]
pub fn ticket_wins_u128(value: &Hash, threshold_u128: u128) -> bool {
    if threshold_u128 == u128::MAX {
        return true;
    }
    let ticket = u128::from_le_bytes(value[..16].try_into().expect("16-byte prefix"));
    ticket < threshold_u128
}

// ---- Regime I: one-shot forward-secure erasing sortition ----

/// Publicly registered forward-secure indexed VRF root of one validator seat.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct YosoPublicKey {
    pub seat: SparseSeat,
    pub batches: u32,
    pub root: Hash,
}

/// Forward-secure evolving secret state of a validator in Regime I.
pub struct YosoErasingVoter {
    seat: SparseSeat,
    batches: u32,
    next_batch: u32,
    state: Hash,
    tree: Tree,
}

impl Drop for YosoErasingVoter {
    fn drop(&mut self) {
        self.state.zeroize();
    }
}

fn yoso_step_state(state: &Hash) -> Hash {
    keccak(&[b"pqtr/sparse/v1/yoso-next", state])
}

fn yoso_per_batch(state: &Hash) -> (Zeroizing<Hash>, Zeroizing<Hash>) {
    let x0 = Zeroizing::new(keccak(&[b"pqtr/sparse/v1/yoso-x0", state]));
    let sig_seed = Zeroizing::new(keccak(&[b"pqtr/sparse/v1/yoso-sig-sk", state]));
    (x0, sig_seed)
}

fn yoso_chain_preimage(x0: &Hash) -> Hash {
    keccak(&[b"pqtr/sparse/v1/yoso-pre", x0])
}

fn yoso_leaf(seat: SparseSeat, batch: u32, x_commit: &Hash, holder: &Hash) -> Hash {
    keccak(&[
        b"pqtr/sparse/v1/yoso-leaf",
        &seat.to_le_bytes(),
        &batch.to_le_bytes(),
        x_commit,
        holder,
    ])
}

fn yoso_ticket_value(seat: SparseSeat, batch: u32, x0: &Hash, beacon: &Hash) -> Hash {
    keccak(&[
        b"pqtr/sparse/v1/yoso-val",
        &seat.to_le_bytes(),
        &batch.to_le_bytes(),
        x0,
        beacon,
    ])
}

fn yoso_statement(seat: SparseSeat, batch: u32, beacon: &Hash, header_digest: &Hash) -> Hash {
    keccak(&[
        b"pqtr/sparse/v1/yoso-stmt",
        &seat.to_le_bytes(),
        &batch.to_le_bytes(),
        beacon,
        header_digest,
    ])
}

/// Verifiable one-shot sortition ticket and one-time signature on a dealing header.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct YosoSignedTicket {
    pub seat: SparseSeat,
    pub batch: u32,
    pub x0_reveal: Hash,
    /// Commitment to the batch's one-time ticket key.
    pub holder: Hash,
    pub path: Path,
    pub sig: OneTimeSignature,
}

impl YosoSignedTicket {
    pub fn wire_bytes(&self) -> usize {
        4 + 4 + 32 + 32 + 4 + 32 * self.path.siblings.len() + TICKET_SIG_BYTES
    }

    pub fn sortition_value(&self, beacon: &Hash) -> Hash {
        yoso_ticket_value(self.seat, self.batch, &self.x0_reveal, beacon)
    }
}

impl YosoErasingVoter {
    pub fn keygen(seat: SparseSeat, batches: u32, master_seed: Hash) -> (YosoPublicKey, Self) {
        assert!(batches >= 1 && batches.is_power_of_two());
        let mut cur = Zeroizing::new(master_seed);
        let mut leaves = Vec::with_capacity(batches as usize);
        for b in 0..batches {
            let (x0, sig_seed) = yoso_per_batch(&cur);
            let x_com = yoso_chain_preimage(&x0);
            let holder = ticket_key(&sig_seed).holder();
            leaves.push(yoso_leaf(seat, b, &x_com, &holder));
            *cur = yoso_step_state(&cur);
        }
        let tree = Tree::new(leaves).expect("non-empty batch tree");
        let pk = YosoPublicKey {
            seat,
            batches,
            root: tree.root(),
        };
        (
            pk,
            Self {
                seat,
                batches,
                next_batch: 0,
                state: master_seed,
                tree,
            },
        )
    }

    pub fn next_batch(&self) -> u32 {
        self.next_batch
    }

    /// Ratchet forward past `batch`, permanently erasing all secret material for `<= batch`.
    pub fn advance_past(&mut self, batch: u32) {
        assert!(batch < self.batches);
        while self.next_batch <= batch {
            let next = yoso_step_state(&self.state);
            self.state.zeroize();
            self.state = next;
            self.next_batch += 1;
        }
    }

    /// Evaluate `batch` on `beacon`; if winning under `params.threshold_u128`, derive a transient
    /// 32-byte dealing seed, construct the dealing via `build_dealing`, sign its `header_digest`,
    /// and erase both the dealing seed and the batch state before returning.
    pub fn try_deal_and_erase<T>(
        &mut self,
        batch: u32,
        beacon: &Hash,
        params: &CohortParams,
        build_dealing: impl FnOnce(&Hash) -> (Hash, T),
    ) -> Result<Option<(YosoSignedTicket, T)>, SparseError> {
        if batch < self.next_batch || batch >= self.batches {
            return Err(SparseError::InvalidTicket);
        }
        while self.next_batch < batch {
            let next = yoso_step_state(&self.state);
            self.state.zeroize();
            self.state = next;
            self.next_batch += 1;
        }
        let (x0, sig_seed) = yoso_per_batch(&self.state);
        let val = yoso_ticket_value(self.seat, batch, &x0, beacon);
        if !ticket_wins_u128(&val, params.threshold_u128) {
            self.advance_past(batch);
            return Ok(None);
        }

        let mut deal_seed = Zeroizing::new([0u8; 32]);
        shake256(
            &[
                b"pqtr/sparse/v1/yoso-deal-seed",
                &self.state,
                &self.seat.to_le_bytes(),
                &batch.to_le_bytes(),
                beacon,
            ],
            &mut *deal_seed,
        );
        let (header_digest, dealing) = build_dealing(&deal_seed);
        deal_seed.zeroize();

        let key = ticket_key(&sig_seed);
        let holder = key.holder();
        let stmt = yoso_statement(self.seat, batch, beacon, &header_digest);
        let sig = key.sign(&stmt);
        let path = self.tree.path(batch).ok_or(SparseError::InvalidTicket)?;
        let ticket = YosoSignedTicket {
            seat: self.seat,
            batch,
            x0_reveal: *x0,
            holder,
            path,
            sig,
        };

        // Ratchet before anything leaves the process: afterwards `self.state` cannot rebuild
        // `deal_seed` or the ticket key under a later corruption.
        self.advance_past(batch);
        Ok(Some((ticket, dealing)))
    }
}

impl YosoPublicKey {
    /// Verify `ticket` and its signature on `header_digest` for `(batch, beacon, params)`.
    pub fn verify_dealing(
        &self,
        batch: u32,
        beacon: &Hash,
        params: &CohortParams,
        header_digest: &Hash,
        ticket: &YosoSignedTicket,
    ) -> bool {
        if ticket.seat != self.seat || ticket.batch != batch || batch >= self.batches {
            return false;
        }
        if ticket.path.index != batch {
            return false;
        }
        let x_com = yoso_chain_preimage(&ticket.x0_reveal);
        let leaf = yoso_leaf(self.seat, batch, &x_com, &ticket.holder);
        if !ticket.path.verify(&self.root, self.batches, leaf) {
            return false;
        }
        let val = ticket.sortition_value(beacon);
        if !ticket_wins_u128(&val, params.threshold_u128) {
            return false;
        }
        let stmt = yoso_statement(self.seat, batch, beacon, header_digest);
        ticket_sig_ok(&ticket.sig, &ticket.holder, &stmt)
    }
}

// ---- Regime II: anonymous roster, self-generated tickets, zero erasure ----

fn anon_leaf(batch: u32, x_commit: &Hash, holder: &Hash) -> Hash {
    keccak(&[
        b"pqtr/sparse/v1/anon-leaf",
        &batch.to_le_bytes(),
        x_commit,
        holder,
    ])
}

fn anon_preimage_commit(preimage: &Hash) -> Hash {
    keccak(&[b"pqtr/sparse/v1/anon-pre", preimage])
}

fn anon_ticket_value(batch: u32, anon_slot: u32, preimage: &Hash, beacon: &Hash) -> Hash {
    keccak(&[
        b"pqtr/sparse/v1/anon-val",
        &batch.to_le_bytes(),
        &anon_slot.to_le_bytes(),
        preimage,
        beacon,
    ])
}

fn anon_statement(batch: u32, anon_slot: u32, beacon: &Hash, header_digest: &Hash) -> Hash {
    keccak(&[
        b"pqtr/sparse/v1/anon-stmt",
        &batch.to_le_bytes(),
        &anon_slot.to_le_bytes(),
        beacon,
        header_digest,
    ])
}

/// One validator's ticket secret for `batch`, derived from a seed only that validator holds.
///
/// The validator submits [`Self::leaf`] and nothing else, privately, to the ticket shuffle. The
/// leaf commits to the sortition preimage and to the one-time ticket key and reveals neither.
pub struct AnonTicketSecret {
    batch: u32,
    ticket_preimage: Hash,
    ots_seed: Hash,
    holder: Hash,
    deal_seed: Hash,
    leaf: Hash,
}

impl Drop for AnonTicketSecret {
    fn drop(&mut self) {
        self.ticket_preimage.zeroize();
        self.ots_seed.zeroize();
        self.deal_seed.zeroize();
    }
}

impl AnonTicketSecret {
    pub fn derive(validator_seed: &Hash, batch: u32) -> Self {
        let b = batch.to_le_bytes();
        let ticket_preimage = keccak(&[b"pqtr/sparse/v1/anon-ticket-sk", validator_seed, &b]);
        let ots_seed = keccak(&[b"pqtr/sparse/v1/anon-ots-sk", validator_seed, &b]);
        let deal_seed = keccak(&[b"pqtr/sparse/v1/anon-deal-seed", validator_seed, &b]);
        let holder = ticket_key(&ots_seed).holder();
        let leaf = anon_leaf(batch, &anon_preimage_commit(&ticket_preimage), &holder);
        Self {
            batch,
            ticket_preimage,
            ots_seed,
            holder,
            deal_seed,
            leaf,
        }
    }

    /// The 32-byte ticket leaf: the validator's only input to the shuffle.
    pub fn leaf(&self) -> Hash {
        self.leaf
    }
}

/// Public per-batch anonymous ticket directory: the Merkle root over the shuffled ticket leaves.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AnonRoster {
    pub n: u32,
    pub batch: u32,
    pub anon_root: Hash,
}

/// The public output of the ticket shuffle for one batch: the `n` ticket leaves in an order no
/// party knows. Anyone builds it from the shuffle transcript; it takes no secret input.
pub struct ShuffledTicketBoard {
    batch: u32,
    leaves: Vec<Hash>,
    tree: Tree,
}

impl ShuffledTicketBoard {
    /// Reject an empty board and any repeated leaf: one leaf is one ticket, and a repeated leaf
    /// would give its owner two sortition draws.
    pub fn new(batch: u32, shuffled_leaves: Vec<Hash>) -> Result<Self, SparseError> {
        if shuffled_leaves.is_empty() || shuffled_leaves.len() > u32::MAX as usize {
            return Err(SparseError::InvalidCommittee);
        }
        let distinct: BTreeSet<&Hash> = shuffled_leaves.iter().collect();
        if distinct.len() != shuffled_leaves.len() {
            return Err(SparseError::InvalidCommittee);
        }
        let tree = Tree::new(shuffled_leaves.clone()).ok_or(SparseError::InvalidCommittee)?;
        Ok(Self {
            batch,
            leaves: shuffled_leaves,
            tree,
        })
    }

    pub fn roster(&self) -> AnonRoster {
        AnonRoster {
            n: self.leaves.len() as u32,
            batch: self.batch,
            anon_root: self.tree.root(),
        }
    }

    /// Locate `secret`'s leaf on the board. Only the owner of the secret can do this.
    pub fn claim(&self, secret: &AnonTicketSecret) -> Option<AnonDealerCredential> {
        if secret.batch != self.batch {
            return None;
        }
        let anon_slot = self.leaves.iter().position(|l| *l == secret.leaf)? as u32;
        Some(AnonDealerCredential {
            batch: self.batch,
            anon_slot,
            ticket_preimage: secret.ticket_preimage,
            ots_seed: secret.ots_seed,
            holder: secret.holder,
            persistent_deal_seed: secret.deal_seed,
            path: self.tree.path(anon_slot)?,
        })
    }
}

/// Apply a known permutation (`perm[seat] = slot`) to the seats' leaves. This stands in for the
/// threshold shuffle in tests and benchmarks: whoever calls it knows the permutation, which no
/// party does in a deployment.
pub fn simulate_ticket_shuffle(
    leaves_by_seat: &[Hash],
    perm: &[u32],
) -> Result<Vec<Hash>, SparseError> {
    let n = leaves_by_seat.len();
    if n == 0 || perm.len() != n {
        return Err(SparseError::InvalidCommittee);
    }
    let mut out: Vec<Option<Hash>> = vec![None; n];
    for (seat, &slot) in perm.iter().enumerate() {
        let cell = out
            .get_mut(slot as usize)
            .ok_or(SparseError::InvalidCommittee)?;
        if cell.replace(leaves_by_seat[seat]).is_some() {
            return Err(SparseError::InvalidCommittee);
        }
    }
    Ok(out.into_iter().map(|c| c.expect("bijection")).collect())
}

/// Persistent, never-erased credential of one validator for `batch`. Opening it shows the board
/// slot, never the seat.
#[derive(Clone)]
pub struct AnonDealerCredential {
    pub batch: u32,
    pub anon_slot: u32,
    ticket_preimage: Hash,
    ots_seed: Hash,
    holder: Hash,
    /// Dealing seed, kept on disk for crash-safe replay.
    persistent_deal_seed: Hash,
    pub path: Path,
}

impl Drop for AnonDealerCredential {
    fn drop(&mut self) {
        self.ticket_preimage.zeroize();
        self.ots_seed.zeroize();
        self.persistent_deal_seed.zeroize();
    }
}

/// The one statement a ticket key has signed. A ticket key signs once; the holder persists this
/// record before a signature leaves the process, and [`AnonDealerCredential::try_deal_zero_erasure`]
/// refuses any other statement afterwards. The record is public data: nothing secret is kept and
/// nothing is erased.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TicketGuard {
    signed: Option<Hash>,
}

impl TicketGuard {
    pub const fn fresh() -> Self {
        Self { signed: None }
    }

    /// Rebuild the guard from its persisted statement after a restart.
    pub const fn restore(signed: Option<Hash>) -> Self {
        Self { signed }
    }

    pub const fn signed_statement(&self) -> Option<Hash> {
        self.signed
    }
}

/// Seat-hiding sortition ticket and one-time signature on a dealing header.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AnonSignedTicket {
    pub batch: u32,
    pub anon_slot: u32,
    pub ticket_preimage: Hash,
    /// Commitment to the slot's one-time ticket key.
    pub holder: Hash,
    pub path: Path,
    pub sig: OneTimeSignature,
}

impl AnonSignedTicket {
    pub fn wire_bytes(&self) -> usize {
        anon_ticket_wire_bytes(self.path.siblings.len())
    }

    pub fn sortition_value(&self, beacon: &Hash) -> Hash {
        anon_ticket_value(self.batch, self.anon_slot, &self.ticket_preimage, beacon)
    }

    pub fn rank(&self, beacon: &Hash) -> TicketRank {
        TicketRank::of(&self.sortition_value(beacon), self.anon_slot)
    }
}

impl AnonDealerCredential {
    pub fn persistent_deal_seed(&self) -> &Hash {
        &self.persistent_deal_seed
    }

    /// Evaluate sortition on `beacon` and, if selected, emit the signed ticket and the dealing.
    /// Nothing is erased, and a replay after a crash reproduces the same ticket and dealing.
    /// Returns [`SparseError::TicketSpent`] if `guard` records a different statement.
    pub fn try_deal_zero_erasure<T>(
        &self,
        guard: &mut TicketGuard,
        beacon: &Hash,
        params: &CohortParams,
        build_dealing: impl FnOnce(&Hash) -> (Hash, T),
    ) -> Result<Option<(AnonSignedTicket, T)>, SparseError> {
        let val = anon_ticket_value(self.batch, self.anon_slot, &self.ticket_preimage, beacon);
        if !ticket_wins_u128(&val, params.threshold_u128) {
            return Ok(None);
        }
        let (header_digest, dealing) = build_dealing(&self.persistent_deal_seed);
        let stmt = anon_statement(self.batch, self.anon_slot, beacon, &header_digest);
        if guard.signed.is_some_and(|s| s != stmt) {
            return Err(SparseError::TicketSpent);
        }
        guard.signed = Some(stmt);
        let sig = ticket_key(&self.ots_seed).sign(&stmt);
        Ok(Some((
            AnonSignedTicket {
                batch: self.batch,
                anon_slot: self.anon_slot,
                ticket_preimage: self.ticket_preimage,
                holder: self.holder,
                path: self.path.clone(),
                sig,
            },
            dealing,
        )))
    }
}

// ---- Ranked cuts: which tickets form the cohort ----

/// Position of a ticket in the canonical order: the sortition value, then the slot. The leading
/// 128 bits are the ones the win threshold tests, so every winning ticket ranks below every
/// losing one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct TicketRank {
    lead: u128,
    rest: u128,
    slot: u32,
}

impl TicketRank {
    fn of(value: &Hash, slot: u32) -> Self {
        Self {
            lead: u128::from_le_bytes(value[..16].try_into().expect("16 bytes")),
            rest: u128::from_le_bytes(value[16..].try_into().expect("16 bytes")),
            slot,
        }
    }
}

/// A dealing header and the ticket that signs it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CutEntry {
    pub header_digest: Hash,
    pub ticket: AnonSignedTicket,
}

/// A [`CutEntry`] whose ticket has been verified against a roster, beacon and parameters.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedEntry {
    entry: CutEntry,
    rank: TicketRank,
}

impl VerifiedEntry {
    pub fn entry(&self) -> &CutEntry {
        &self.entry
    }

    pub fn slot(&self) -> u32 {
        self.entry.ticket.anon_slot
    }

    pub fn rank(&self) -> TicketRank {
        self.rank
    }
}

impl AnonRoster {
    /// Verify one anonymous sortition ticket and signature without learning the author's seat.
    pub fn verify_ticket(
        &self,
        beacon: &Hash,
        params: &CohortParams,
        header_digest: &Hash,
        ticket: &AnonSignedTicket,
    ) -> bool {
        if ticket.batch != self.batch || ticket.anon_slot >= self.n {
            return false;
        }
        if ticket.path.index != ticket.anon_slot {
            return false;
        }
        let x_com = anon_preimage_commit(&ticket.ticket_preimage);
        let leaf = anon_leaf(self.batch, &x_com, &ticket.holder);
        if !ticket.path.verify(&self.anon_root, self.n, leaf) {
            return false;
        }
        if !ticket_wins_u128(&ticket.sortition_value(beacon), params.threshold_u128) {
            return false;
        }
        let stmt = anon_statement(self.batch, ticket.anon_slot, beacon, header_digest);
        ticket_sig_ok(&ticket.sig, &ticket.holder, &stmt)
    }

    /// Verify `entry` and attach its rank.
    pub fn admit(
        &self,
        beacon: &Hash,
        params: &CohortParams,
        entry: CutEntry,
    ) -> Result<VerifiedEntry, SparseError> {
        if !self.verify_ticket(beacon, params, &entry.header_digest, &entry.ticket) {
            return Err(SparseError::InvalidTicket);
        }
        let rank = entry.ticket.rank(beacon);
        Ok(VerifiedEntry { entry, rank })
    }
}

/// Two valid tickets of one slot on different dealing headers: the slot's one-time key signed
/// twice. Anyone can check it, and the slot is excluded from every cut by a validator that holds
/// it. Only the owner of a ticket key can produce one, so it never removes an honest dealer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AnonDoubleTicket {
    pub first: CutEntry,
    pub second: CutEntry,
}

impl AnonDoubleTicket {
    /// The equivocating slot, if this is valid evidence.
    pub fn verify(&self, roster: &AnonRoster, beacon: &Hash, params: &CohortParams) -> Option<u32> {
        let slot = self.first.ticket.anon_slot;
        (self.second.ticket.anon_slot == slot
            && self.first.header_digest != self.second.header_digest
            && roster.verify_ticket(
                beacon,
                params,
                &self.first.header_digest,
                &self.first.ticket,
            )
            && roster.verify_ticket(
                beacon,
                params,
                &self.second.header_digest,
                &self.second.ticket,
            ))
        .then_some(slot)
    }
}

/// Why a validator refuses to vote for a cut.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CutReject {
    /// The cut leaves out a ticket this validator has seen that ranks below a member of the cut.
    OmitsLowerTicket { slot: u32 },
    /// The cut carries a slot this validator holds double-ticket evidence against.
    EquivocatedSlot { slot: u32 },
}

/// The cohort of one ceremony: verified tickets in ascending rank, between `m_qual_min` and
/// `m_qual_max` of them, one per slot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RankedCut {
    entries: Vec<VerifiedEntry>,
    digest: Hash,
}

impl RankedCut {
    /// Order verified entries by rank and check the size and one-ticket-per-slot rules.
    pub fn from_verified(
        params: &CohortParams,
        mut entries: Vec<VerifiedEntry>,
    ) -> Result<Self, SparseError> {
        entries.sort_by_key(|e| e.rank);
        if entries.windows(2).any(|w| w[0].slot() == w[1].slot()) {
            return Err(SparseError::DuplicateDealer);
        }
        let mut slots: Vec<u32> = entries.iter().map(|e| e.slot()).collect();
        slots.sort_unstable();
        if slots.windows(2).any(|w| w[0] == w[1]) {
            return Err(SparseError::DuplicateDealer);
        }
        if entries.len() < params.m_qual_min {
            return Err(SparseError::InsufficientQualifiedDealers {
                have: entries.len(),
                need: params.m_qual_min,
            });
        }
        if entries.len() > params.m_qual_max {
            return Err(SparseError::InvalidDealing);
        }
        let mut bytes = Vec::with_capacity(entries.len() * 68);
        for e in &entries {
            bytes.extend_from_slice(&e.slot().to_le_bytes());
            bytes.extend_from_slice(&e.entry.header_digest);
            bytes.extend_from_slice(&keccak(&[&e.entry.ticket.sig.encode()]));
        }
        let digest = keccak(&[b"pqtr/sparse/v1/ranked-cut", &bytes]);
        Ok(Self { entries, digest })
    }

    /// Verify a cut received from a proposer: every ticket against `roster`, then the cut rules.
    pub fn verify_entries(
        roster: &AnonRoster,
        beacon: &Hash,
        params: &CohortParams,
        entries: Vec<CutEntry>,
    ) -> Result<Self, SparseError> {
        let verified = entries
            .into_iter()
            .map(|e| roster.admit(beacon, params, e))
            .collect::<Result<Vec<_>, _>>()?;
        Self::from_verified(params, verified)
    }

    pub fn digest(&self) -> Hash {
        self.digest
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Entries in ascending rank.
    pub fn entries(&self) -> &[VerifiedEntry] {
        &self.entries
    }

    fn max_rank(&self) -> Option<TicketRank> {
        self.entries.last().map(|e| e.rank)
    }

    fn header_of(&self, slot: u32) -> Option<&Hash> {
        self.entries
            .iter()
            .find(|e| e.slot() == slot)
            .map(|e| &e.entry.header_digest)
    }
}

enum SlotView {
    One(VerifiedEntry),
    Equivocated(AnonDoubleTicket),
}

/// What [`TicketView::observe`] learned from an entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Observation {
    Fresh,
    Known,
    /// The slot signed two headers; the evidence is attached and the slot is now excluded.
    Equivocation(Box<AnonDoubleTicket>),
}

/// One validator's view of the tickets disseminated for a ceremony, and its voting rule.
pub struct TicketView {
    roster: AnonRoster,
    beacon: Hash,
    params: CohortParams,
    slots: BTreeMap<u32, SlotView>,
}

impl TicketView {
    pub fn new(roster: AnonRoster, beacon: Hash, params: CohortParams) -> Self {
        Self {
            roster,
            beacon,
            params,
            slots: BTreeMap::new(),
        }
    }

    /// Verify and record a disseminated entry.
    pub fn observe(&mut self, entry: CutEntry) -> Result<Observation, SparseError> {
        let verified = self.roster.admit(&self.beacon, &self.params, entry)?;
        Ok(self.record(verified))
    }

    /// Record an entry already verified against this view's roster, beacon and parameters.
    fn record(&mut self, verified: VerifiedEntry) -> Observation {
        let slot = verified.slot();
        match self.slots.get(&slot) {
            None => {
                self.slots.insert(slot, SlotView::One(verified));
                Observation::Fresh
            }
            Some(SlotView::Equivocated(_)) => Observation::Known,
            Some(SlotView::One(have))
                if have.entry.header_digest == verified.entry.header_digest =>
            {
                Observation::Known
            }
            Some(SlotView::One(have)) => {
                let evidence = AnonDoubleTicket {
                    first: have.entry.clone(),
                    second: verified.entry,
                };
                self.slots
                    .insert(slot, SlotView::Equivocated(evidence.clone()));
                Observation::Equivocation(Box::new(evidence))
            }
        }
    }

    /// Record every entry of a received cut, so that a cut cannot hide an equivocation from the
    /// validator that votes on it.
    pub fn observe_cut(&mut self, cut: &RankedCut) -> Vec<AnonDoubleTicket> {
        cut.entries
            .iter()
            .filter_map(|e| match self.observe(e.entry.clone()) {
                Ok(Observation::Equivocation(ev)) => Some(*ev),
                Ok(Observation::Fresh | Observation::Known) | Err(_) => None,
            })
            .collect()
    }

    pub fn equivocations(&self) -> impl Iterator<Item = &AnonDoubleTicket> {
        self.slots.values().filter_map(|s| match s {
            SlotView::Equivocated(ev) => Some(ev),
            SlotView::One(_) => None,
        })
    }

    /// Tickets seen once, i.e. eligible for a cut.
    pub fn eligible_count(&self) -> usize {
        self.slots
            .values()
            .filter(|s| matches!(s, SlotView::One(_)))
            .count()
    }

    /// The cut an honest proposer assembles: the `m_qual_max` lowest-ranked eligible tickets.
    pub fn propose_cut(&self) -> Result<RankedCut, SparseError> {
        let mut eligible: Vec<VerifiedEntry> = self
            .slots
            .values()
            .filter_map(|s| match s {
                SlotView::One(v) => Some(v.clone()),
                SlotView::Equivocated(_) => None,
            })
            .collect();
        eligible.sort_by_key(|e| e.rank);
        eligible.truncate(self.params.m_qual_max);
        RankedCut::from_verified(&self.params, eligible)
    }

    /// The voting rule. An honest validator votes for `cut` only if this returns `Ok`: the cut
    /// omits no ticket the validator has seen ranking below a member of the cut, and carries no
    /// slot the validator holds double-ticket evidence against.
    pub fn vote_on(&self, cut: &RankedCut) -> Result<(), CutReject> {
        let Some(max_rank) = cut.max_rank() else {
            return Ok(());
        };
        for (&slot, view) in &self.slots {
            match (view, cut.header_of(slot)) {
                (SlotView::Equivocated(_), Some(_)) => {
                    return Err(CutReject::EquivocatedSlot { slot });
                }
                (SlotView::One(seen), Some(header)) if *header != seen.entry.header_digest => {
                    return Err(CutReject::EquivocatedSlot { slot });
                }
                (SlotView::One(seen), None) if seen.rank < max_rank => {
                    return Err(CutReject::OmitsLowerTicket { slot });
                }
                _ => {}
            }
        }
        Ok(())
    }
}

/// Votes a cut needs: `2f + 1`, so that any two certified cuts share an honest voter and every
/// certified cut has `f + 1` honest voters.
pub const fn cut_quorum(f: usize) -> usize {
    2 * f + 1
}

/// The statement a validator signs to vote for a cut.
pub fn cut_vote_statement(roster: &AnonRoster, beacon: &Hash, cut_digest: &Hash) -> Hash {
    keccak(&[
        b"pqtr/sparse/v1/cut-vote",
        &roster.batch.to_le_bytes(),
        &roster.n.to_le_bytes(),
        &roster.anon_root,
        beacon,
        cut_digest,
    ])
}

/// `2f + 1` validator votes for one cut. The vote signature scheme is the committee's own
/// (`S` is its signature type, `verify_vote` its verifier).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CutCertificate<S> {
    pub cut_digest: Hash,
    pub votes: Vec<(SparseSeat, S)>,
}

impl<S> CutCertificate<S> {
    pub fn verify(
        &self,
        n: usize,
        f: usize,
        roster: &AnonRoster,
        beacon: &Hash,
        verify_vote: impl Fn(SparseSeat, &Hash, &S) -> bool,
    ) -> bool {
        let stmt = cut_vote_statement(roster, beacon, &self.cut_digest);
        let mut seats = BTreeSet::new();
        self.votes.iter().all(|(seat, sig)| {
            (*seat as usize) < n && seats.insert(*seat) && verify_vote(*seat, &stmt, sig)
        }) && seats.len() >= cut_quorum(f)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_tails_and_128bit_cohort_scaling_to_100k() {
        // Exact small checks:
        // Pr[Bin(10, 0.5) < 3] = (1 + 10 + 45) / 1024 = 56 / 1024.
        let got_bin = log2_binomial_lower_lt(10, 0.5, 3);
        let want_bin = (56.0f64 / 1024.0).log2();
        assert!(
            (got_bin - want_bin).abs() < 1e-11,
            "{got_bin} vs {want_bin}"
        );

        // Pr[Hypergeom(10, 6, 5) <= 1] = C(6,1)*C(4,4) / C(10,5) = 6 / 252.
        // Note draws = 5 > total - marked = 4, exercising the draws > unmarked branch!
        let got_hg = log2_hypergeom_lower_le(10, 6, 5, 1);
        let want_hg = (6.0f64 / 252.0).log2();
        assert!((got_hg - want_hg).abs() < 1e-11, "{got_hg} vs {want_hg}");

        // Edge cases: impossible events return -inf, tautological events return 0.0.
        assert_eq!(log2_hypergeom_lower_le(10, 6, 5, 0), f64::NEG_INFINITY);
        assert_eq!(log2_hypergeom_lower_le(10, 6, 5, 5), 0.0);
        assert_eq!(log2_hypergeom_upper_ge(10, 6, 5, 6), f64::NEG_INFINITY);
        assert_eq!(log2_hypergeom_upper_ge(10, 6, 5, 0), 0.0);
        // Complement symmetry: Pr[HG(10,6,5) >= 4] = Pr[HG(10,4,5) <= 1] = (C(6,4)*C(4,1)+C(6,5)*C(4,0))/252 = 66/252.
        let got_hg_up = log2_hypergeom_upper_ge(10, 6, 5, 4);
        let want_hg_up = (66.0f64 / 252.0).log2();
        assert!((got_hg_up - want_hg_up).abs() < 1e-11);

        // Public non-erasing adaptive break check:
        assert!(public_non_erasing_adaptive_broken(100_000, 33_333, 420));

        // 128-bit cohort parameters across n = 4 .. 100,000 stay O(1) (~358..391 dealers at large n).
        for (n, want_m_min) in [
            (4usize, 2usize),
            (16, 6),
            (100, 34),
            (2_000, 78),
            (4_096, 80),
            (16_384, 81),
            (32_768, 81),
            (100_000, 81),
        ] {
            let f = (n - 1) / 3;
            let cp = cohort_params(n, f, 128).unwrap();
            assert_eq!(cp.m_qual_min, want_m_min, "n={n}");
            assert!(cp.log2_completeness_fail <= -128.0);
            assert!(cp.log2_hypergeom_secrecy_fail <= -128.0);
            assert!(cp.log2_bft_union_secrecy_fail <= -128.0);
            // The cap sits above the mean and is itself exceeded with probability <= 2^-128,
            // and one step below it that no longer holds (the cap is the smallest such).
            assert!(cp.m_qual_min <= cp.m_qual_max && cp.m_qual_max <= n);
            assert!(cp.log2_cap_overflow_fail <= -128.0);
            if cp.m_qual_max > cp.m_qual_min {
                assert!(
                    log2_binomial_upper_gt(n as u64, cp.p_sort, cp.m_qual_max as u64 - 1) > -128.0
                );
            }
            if n >= 2_000 {
                assert!(
                    (350.0..=400.0).contains(&cp.expected_dealers),
                    "n={n} expected_dealers={}",
                    cp.expected_dealers
                );
                assert!((cp.m_qual_max as f64) > cp.expected_dealers);
                assert!(cp.m_qual_max < 700, "n={n} cap={}", cp.m_qual_max);
            }
        }

        // Censored-leader and Vandermonde cohort parameterizers at 128-bit security up to n = 100,000.
        for n in [100usize, 4_096, 32_768, 100_000] {
            let f = (n - 1) / 3;
            let cl = cohort_params_censored_leader(n, f, 1, 128).unwrap();
            assert!(cl.log2_completeness_fail <= -128.0);
            assert!(cl.log2_hypergeom_secrecy_fail <= -128.0);
            assert!(cl.log2_bft_union_secrecy_fail <= -128.0);
            assert!(cl.log2_cap_overflow_fail <= -128.0);
            let vc = vandermonde_cohort_params(n, f, 16.min(n - 2 * f), 128).unwrap();
            assert!(vc.log2_corrupt_overflow_fail <= -128.0);
            assert!(vc.log2_completeness_fail <= -128.0);
            assert!(vc.worst_case_yield >= 16.min(n - 2 * f));
        }

        // What the rank-prefix rule buys at n = 100,000: the cohort floor and expected cohort an
        // honest majority needs against a censoring proposer, with and without the rule.
        let closed = cohort_params(100_000, 33_333, 128).unwrap();
        let open = cohort_params_censored_leader(100_000, 33_333, 1, 128).unwrap();
        assert_eq!((closed.m_qual_min, open.m_qual_min), (81, 1_389));
        assert!(open.expected_dealers > 7.0 * closed.expected_dealers);
        // The thresholds `PanZk.Bushel.SparseDealing` certifies in exact arithmetic
        // (`thrRankClosed100k` with cap 674, `thrCensored100k` with floor 1,389): the float
        // search lands on them to within the last few bits of an f64.
        let near = |got: u128, want: u128| got.abs_diff(want) < want >> 40;
        assert!(near(
            closed.threshold_u128,
            1_327_279_367_951_085_179_797_203_635_622_903_808
        ));
        assert!(near(
            open.threshold_u128,
            9_828_943_196_090_614_893_815_783_507_638_616_064
        ));
        assert_eq!(closed.m_qual_max, 674);
    }

    fn all_win(mut cp: CohortParams, m_min: usize, m_max: usize) -> CohortParams {
        cp.threshold_u128 = u128::MAX;
        cp.m_qual_min = m_min;
        cp.m_qual_max = m_max;
        cp
    }

    /// Board, roster and credentials for `n` self-generated tickets under `perm`.
    fn anon_setup(
        n: usize,
        batch: u32,
        tag: u8,
        perm: &[u32],
    ) -> (ShuffledTicketBoard, Vec<AnonDealerCredential>) {
        let secrets: Vec<AnonTicketSecret> = (0..n)
            .map(|seat| {
                AnonTicketSecret::derive(&keccak(&[&[tag], &(seat as u32).to_le_bytes()]), batch)
            })
            .collect();
        let leaves: Vec<Hash> = secrets.iter().map(|s| s.leaf()).collect();
        let board =
            ShuffledTicketBoard::new(batch, simulate_ticket_shuffle(&leaves, perm).unwrap())
                .unwrap();
        let creds = secrets
            .iter()
            .map(|s| board.claim(s).expect("own leaf is on the board"))
            .collect();
        (board, creds)
    }

    fn deal_entry(
        cred: &AnonDealerCredential,
        guard: &mut TicketGuard,
        beacon: &Hash,
        cp: &CohortParams,
        tag: &[u8],
    ) -> Option<CutEntry> {
        cred.try_deal_zero_erasure(guard, beacon, cp, |seed| (keccak(&[tag, seed]), ()))
            .unwrap()
            .map(|(ticket, ())| CutEntry {
                header_digest: keccak(&[tag, cred.persistent_deal_seed()]),
                ticket,
            })
    }

    #[test]
    fn yoso_erasing_tickets_verify_reject_tampering_and_refuse_replay() {
        let cp = all_win(cohort_params(64, 21, 40).unwrap(), 1, 64);
        let beacon = [0x5a; 32];
        let (pk, mut voter) = YosoErasingVoter::keygen(7, 8, [0x11; 32]);
        let (ticket, hdr) = voter
            .try_deal_and_erase(0, &beacon, &cp, |seed| {
                let h = keccak(&[b"hdr", seed]);
                (h, h)
            })
            .unwrap()
            .expect("u128::MAX threshold always wins");
        assert_eq!(ticket.wire_bytes(), 4 + 4 + 32 + 32 + 4 + 32 * 3 + 1_184);
        assert_eq!(voter.next_batch(), 1);
        assert!(pk.verify_dealing(0, &beacon, &cp, &hdr, &ticket));
        assert!(!pk.verify_dealing(0, &beacon, &cp, &[0u8; 32], &ticket));
        assert!(!pk.verify_dealing(0, &[0x5b; 32], &cp, &hdr, &ticket));
        assert!(!pk.verify_dealing(1, &beacon, &cp, &hdr, &ticket));
        assert!(
            voter
                .try_deal_and_erase(0, &beacon, &cp, |s| (*s, ()))
                .is_err()
        );
        let mut bad_ticket = ticket.clone();
        bad_ticket.sig.chains[0][0] ^= 1;
        assert!(!pk.verify_dealing(0, &beacon, &cp, &hdr, &bad_ticket));
        // A signature under another Winternitz parameter is refused before any chain is walked.
        let mut wrong_w = ticket.clone();
        wrong_w.sig.w = Winternitz::W32;
        assert!(!pk.verify_dealing(0, &beacon, &cp, &hdr, &wrong_w));
        // A losing draw still ratchets.
        let mut never = cp;
        never.threshold_u128 = 0;
        assert!(
            voter
                .try_deal_and_erase(1, &beacon, &never, |s| (*s, ()))
                .unwrap()
                .is_none()
        );
        assert_eq!(voter.next_batch(), 2);
    }

    #[test]
    fn anon_tickets_are_self_generated_one_shot_and_double_signing_is_evidence() {
        let n = 64usize;
        let f = (n - 1) / 3;
        let cp = cohort_params(n, f, 40).unwrap();
        let beacon = [0x5a; 32];
        let perm: Vec<u32> = (0..n as u32).map(|i| (i * 19 + 5) % (n as u32)).collect();

        // The shuffle stand-in rejects a non-permutation; the board rejects a repeated leaf.
        let l = |b: u8| keccak(&[&[b]]);
        assert_eq!(
            simulate_ticket_shuffle(&[l(0), l(1), l(2), l(3)], &[0, 1, 1, 2]).err(),
            Some(SparseError::InvalidCommittee)
        );
        assert_eq!(
            simulate_ticket_shuffle(&[l(0), l(1), l(2), l(3)], &[0, 1, 2, 4]).err(),
            Some(SparseError::InvalidCommittee)
        );
        assert!(ShuffledTicketBoard::new(0, vec![l(0), l(1), l(0)]).is_err());
        assert!(ShuffledTicketBoard::new(0, Vec::new()).is_err());

        let (board, creds) = anon_setup(n, 3, 0x99, &perm);
        let roster = board.roster();
        for (seat, cred) in creds.iter().enumerate() {
            assert_eq!(cred.anon_slot, perm[seat]);
        }
        // A secret of another batch, or of a validator that is not on the board, claims nothing.
        assert!(
            board
                .claim(&AnonTicketSecret::derive(&[1; 32], 4))
                .is_none()
        );
        assert!(
            board
                .claim(&AnonTicketSecret::derive(&[1; 32], 3))
                .is_none()
        );

        let mut view = TicketView::new(roster.clone(), beacon, cp);
        let mut winners = 0usize;
        let mut checked = false;
        for cred in &creds {
            let mut guard = TicketGuard::fresh();
            let Some(e1) = deal_entry(cred, &mut guard, &beacon, &cp, b"anon-hdr") else {
                assert_eq!(guard.signed_statement(), None);
                continue;
            };
            winners += 1;
            // Crash-restart: the restored guard and the kept credential reproduce the ticket.
            let mut restored = TicketGuard::restore(guard.signed_statement());
            let e2 = deal_entry(cred, &mut restored, &beacon, &cp, b"anon-hdr").unwrap();
            assert_eq!(e1, e2);
            // Any other statement under the same ticket key is refused.
            assert_eq!(
                cred.try_deal_zero_erasure(&mut restored, &beacon, &cp, |s| {
                    (keccak(&[b"other", s]), ())
                })
                .err(),
                Some(SparseError::TicketSpent)
            );
            assert_eq!(view.observe(e1.clone()), Ok(Observation::Fresh));
            assert_eq!(view.observe(e2), Ok(Observation::Known));

            if !checked {
                checked = true;
                assert_eq!(e1.ticket.wire_bytes(), anon_ticket_wire_bytes(6));
                // Wrong header, wrong beacon, tampered signature, wrong slot.
                assert!(!roster.verify_ticket(&beacon, &cp, &[0u8; 32], &e1.ticket));
                assert!(!roster.verify_ticket(&[0x5b; 32], &cp, &e1.header_digest, &e1.ticket));
                let mut bad = e1.ticket.clone();
                bad.sig.chains[3][0] ^= 0x80;
                assert!(!roster.verify_ticket(&beacon, &cp, &e1.header_digest, &bad));
                let mut moved = e1.ticket.clone();
                moved.anon_slot ^= 1;
                moved.path.index ^= 1;
                assert!(!roster.verify_ticket(&beacon, &cp, &e1.header_digest, &moved));

                // A dealer that ignores its guard signs a second header: both tickets verify,
                // together they are evidence, and the slot leaves the view.
                let other =
                    deal_entry(cred, &mut TicketGuard::fresh(), &beacon, &cp, b"other").unwrap();
                let Ok(Observation::Equivocation(ev)) = view.observe(other.clone()) else {
                    panic!("second header of one slot must be reported");
                };
                assert_eq!(ev.verify(&roster, &beacon, &cp), Some(cred.anon_slot));
                // The same entry twice is not evidence, nor are two different slots.
                let same = AnonDoubleTicket {
                    first: e1.clone(),
                    second: e1.clone(),
                };
                assert_eq!(same.verify(&roster, &beacon, &cp), None);
                assert_eq!(view.observe(other), Ok(Observation::Known));
                assert_eq!(view.equivocations().count(), 1);
                winners -= 1;
            }
        }
        assert!(checked);
        assert_eq!(view.eligible_count(), winners);
        let cut = view.propose_cut().unwrap();
        assert!(cut.len() >= cp.m_qual_min && cut.len() <= cp.m_qual_max);
        assert!(cut.entries().windows(2).all(|w| w[0].rank() < w[1].rank()));
        assert_eq!(view.vote_on(&cut), Ok(()));

        // A cut verifies from its wire entries, and a certificate needs 2f + 1 distinct valid votes.
        let wire: Vec<CutEntry> = cut.entries().iter().map(|e| e.entry().clone()).collect();
        let rebuilt = RankedCut::verify_entries(&roster, &beacon, &cp, wire.clone()).unwrap();
        assert_eq!(rebuilt.digest(), cut.digest());
        let mut forged = wire;
        forged[0].header_digest[0] ^= 1;
        assert_eq!(
            RankedCut::verify_entries(&roster, &beacon, &cp, forged).err(),
            Some(SparseError::InvalidTicket)
        );
        let vote =
            |seat: SparseSeat, stmt: &Hash| keccak(&[b"vote-key", &seat.to_le_bytes(), stmt]);
        let check = |seat: SparseSeat, stmt: &Hash, sig: &Hash| *sig == vote(seat, stmt);
        let stmt = cut_vote_statement(&roster, &beacon, &cut.digest());
        let mut cert = CutCertificate {
            cut_digest: cut.digest(),
            votes: (0..cut_quorum(f) as SparseSeat)
                .map(|s| (s, vote(s, &stmt)))
                .collect(),
        };
        assert!(cert.verify(n, f, &roster, &beacon, check));
        assert!(!cert.verify(n, f, &roster, &[0x5b; 32], check));
        cert.votes[1].0 = 0;
        assert!(!cert.verify(n, f, &roster, &beacon, check));
        cert.votes.truncate(cut_quorum(f) - 1);
        assert!(!cert.verify(n, f, &roster, &beacon, check));
    }

    /// Every cut a proposer could assemble from 8 tickets, voted on by an honest validator that
    /// has seen every honest ticket (and the corrupt ones only if the cut shows them). The
    /// proposer gets a cut with no honest dealer past the vote exactly when the `m_qual_min`
    /// lowest-ranked tickets are all corrupt, and every accepted cut holds every honest ticket
    /// among those lowest: `rank_prefix_cut_contains_lowest_honest` on the real voting rule.
    #[test]
    fn rank_prefix_rule_defeats_a_censoring_proposer_over_every_cut() {
        let n = 8usize;
        let m_min = 2usize;
        let corrupt_seats = [0usize, 1];
        let perm: Vec<u32> = (0..n as u32).map(|i| (i * 3 + 1) % (n as u32)).collect();
        let (board, creds) = anon_setup(n, 7, 0x42, &perm);
        let roster = board.roster();
        let cp = all_win(cohort_params(n, 2, 40).unwrap(), m_min, n);

        let (mut breaks, mut naive_blocked, beacons) = (0u32, 0u32, 40u32);
        for b in 0..beacons {
            let beacon = keccak(&[b"beacon", &b.to_le_bytes()]);
            let entries: Vec<VerifiedEntry> = creds
                .iter()
                .map(|c| {
                    let e = deal_entry(c, &mut TicketGuard::fresh(), &beacon, &cp, b"h").unwrap();
                    roster.admit(&beacon, &cp, e).unwrap()
                })
                .collect();
            let is_corrupt = |seat: usize| corrupt_seats.contains(&seat);
            let mut by_rank: Vec<usize> = (0..n).collect();
            by_rank.sort_by_key(|&s| entries[s].rank());
            let lowest = &by_rank[..m_min];
            let lowest_all_corrupt = lowest.iter().all(|&s| is_corrupt(s));

            let mut honest_free_cut_accepted = false;
            for mask in 0u32..(1 << n) {
                if (mask.count_ones() as usize) < m_min {
                    continue;
                }
                let in_cut = |seat: usize| mask >> seat & 1 == 1;
                let cut = RankedCut::from_verified(
                    &cp,
                    (0..n)
                        .filter(|&s| in_cut(s))
                        .map(|s| entries[s].clone())
                        .collect(),
                )
                .unwrap();
                let mut view = TicketView::new(roster.clone(), beacon, cp);
                for seat in (0..n).filter(|&s| !is_corrupt(s) || in_cut(s)) {
                    assert_eq!(view.record(entries[seat].clone()), Observation::Fresh);
                }
                if view.vote_on(&cut).is_err() {
                    continue;
                }
                for &seat in lowest.iter().filter(|&&s| !is_corrupt(s)) {
                    assert!(
                        in_cut(seat),
                        "beacon {b} mask {mask:#b} drops lowest honest {seat}"
                    );
                }
                honest_free_cut_accepted |= (0..n).filter(|&s| in_cut(s)).all(is_corrupt);
            }
            assert_eq!(honest_free_cut_accepted, lowest_all_corrupt, "beacon {b}");
            breaks += u32::from(lowest_all_corrupt);
            naive_blocked += u32::from(!lowest_all_corrupt);
        }
        // Without the rule the proposer's two own tickets always form an honest-free cut of size
        // m_min. With it that works only when both rank lowest: C(2,2) / C(8,2) = 1/28 of beacons.
        assert!(
            naive_blocked > beacons * 3 / 4,
            "blocked {naive_blocked}/{beacons}"
        );
        assert!(breaks <= beacons / 4, "breaks {breaks}/{beacons}");
    }

    #[test]
    fn a_validator_refuses_cuts_that_omit_lower_tickets_or_carry_equivocators() {
        let n = 8usize;
        let perm: Vec<u32> = (0..n as u32).collect();
        let (board, creds) = anon_setup(n, 9, 0x17, &perm);
        let roster = board.roster();
        let cp = all_win(cohort_params(n, 2, 40).unwrap(), 2, 4);
        let beacon = [0xc3; 32];
        let mut entries: Vec<VerifiedEntry> = creds
            .iter()
            .map(|c| {
                let e = deal_entry(c, &mut TicketGuard::fresh(), &beacon, &cp, b"h").unwrap();
                roster.admit(&beacon, &cp, e).unwrap()
            })
            .collect();
        entries.sort_by_key(|e| e.rank());
        let mut view = TicketView::new(roster.clone(), beacon, cp);
        for e in &entries {
            view.observe(e.entry().clone()).unwrap();
        }
        // The honest proposal is the m_qual_max lowest, and the cap is enforced on any cut.
        let cut = view.propose_cut().unwrap();
        assert_eq!(cut.entries(), &entries[..4]);
        assert_eq!(view.vote_on(&cut), Ok(()));
        assert_eq!(
            RankedCut::from_verified(&cp, entries[..5].to_vec()).err(),
            Some(SparseError::InvalidDealing)
        );
        assert!(matches!(
            RankedCut::from_verified(&cp, entries[..1].to_vec()),
            Err(SparseError::InsufficientQualifiedDealers { have: 1, need: 2 })
        ));
        assert_eq!(
            RankedCut::from_verified(&cp, vec![entries[0].clone(), entries[0].clone()]).err(),
            Some(SparseError::DuplicateDealer)
        );
        // Skipping rank 1 for rank 2 is refused and names the omitted slot; a shorter prefix is fine.
        let skip =
            RankedCut::from_verified(&cp, vec![entries[0].clone(), entries[2].clone()]).unwrap();
        assert_eq!(
            view.vote_on(&skip),
            Err(CutReject::OmitsLowerTicket {
                slot: entries[1].slot()
            })
        );
        let prefix = RankedCut::from_verified(&cp, entries[..2].to_vec()).unwrap();
        assert_eq!(view.vote_on(&prefix), Ok(()));

        // A cut carrying a second header for a slot the validator already saw is refused, and
        // reading the cut into the view yields the evidence.
        let slot0 = entries[0].slot() as usize;
        let other =
            deal_entry(&creds[slot0], &mut TicketGuard::fresh(), &beacon, &cp, b"x").unwrap();
        let swapped = RankedCut::from_verified(
            &cp,
            vec![
                roster.admit(&beacon, &cp, other).unwrap(),
                entries[1].clone(),
            ],
        )
        .unwrap();
        assert_eq!(
            view.vote_on(&swapped),
            Err(CutReject::EquivocatedSlot {
                slot: entries[0].slot()
            })
        );
        let evidence = view.observe_cut(&swapped);
        assert_eq!(evidence.len(), 1);
        assert_eq!(
            evidence[0].verify(&roster, &beacon, &cp),
            Some(entries[0].slot())
        );
        // With the slot excluded, the honest proposal moves on to the next four tickets.
        assert_eq!(view.propose_cut().unwrap().entries(), &entries[1..5]);
        assert_eq!(
            view.vote_on(&prefix),
            Err(CutReject::EquivocatedSlot {
                slot: entries[0].slot()
            })
        );
    }
}
