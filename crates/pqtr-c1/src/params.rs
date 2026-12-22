//! C1 v2 parameters (Profile R: threshold `t = f + 1`, rank 1).
//!
//! The ring is `R_q = Z_q[X]/(X^d + 1)` with `d` a power of two and `q ≡ 1 (mod 2d)`; both are
//! fields of [`C1Params`], not constants. `P_R4096` is the profile of `docs/c1/v2/params.md` §3.
//! `P_R4096_N2000` is derived in `docs/c1/v2/IMPLEMENTATION_NOTES.md` for `n = 2000`;
//! `P_R4096_N4` and `P_R4096_N7` in `docs/c1/v2/params.md` §7.6 for committees of four and seven.
//! `TOY_D256` keeps every width of `P_R4096` at degree 256; it has no security and exists so that
//! protocol-logic tests are fast.

/// Number of ternary projections in every V3S proof (spec §0 #8).
pub const V3S_ROWS: usize = 384;
/// Projected combinations per block of a dealing proof (`t2`, `v3s::PROJECTED`).
pub const V3S_PROJECTED: usize = crate::v3s::PROJECTED;
/// Bits dropped from the public key element `b`. v2 sends `b` at full precision (spec §0 #9).
pub const NU_B: u32 = 0;
/// Number of coefficients of `v` that are sent: one per bit of the encapsulated seed.
pub const KEM_MSG_BITS: usize = 256;

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct C1Params {
    pub name: &'static str,
    /// Ring degree `d` (power of two, `256 <= d <= 4096`).
    pub d: usize,
    /// Prime modulus, `q ≡ 1 (mod 8192)`, `2^50 < q < 2^62`.
    pub q: u64,
    pub q_bits: u32,
    /// `log2(beta)`; `M = ceil((q - 1) / (2 beta))`.
    pub beta_bits: u32,
    /// Per-dealer width of the trapdoor dealing `(s', s)`.
    pub sigma_s_deal: f64,
    /// Per-dealer width of the mask dealing `(p0, p1)`.
    pub sigma_p_deal: f64,
    /// Per-dealer width of the identity-block mask dealing `p3`.
    pub sigma_p_prime_deal: f64,
    /// Encryption width.
    pub sigma_r: f64,
    pub nu_u1: u32,
    pub nu_u2: u32,
    pub nu_v: u32,
    /// `log2` of the number of releases one master key is budgeted for.
    pub log2_releases: u32,
    /// Slack (accepted norm over honest norm) of a malicious dealer that the decryption-noise
    /// budget covers (params.md §1 item 6). It is at least what the V3S check proves at 384
    /// rows and 2^-192 per challenge for every block (`v3s::proven_slack`: 11.1 for the pair
    /// `(p0, p1)`, 12.5 for `p3`).
    pub gamma_dec: f64,
    /// Slack used for the `KeyValid` norm bound. It covers the same proven slack, so no dealing
    /// that passes V3S makes an honest combination fail the norm check.
    pub gamma_key: f64,
    /// The largest Byzantine bound `f` the decryption-noise budget was derived for (`f`
    /// malicious Prep dealers at slack `gamma_dec`).
    pub max_f: usize,
    /// The smallest number of honest DKG dealers, `n - 2f`, for which the Hint-RLWE condition
    /// (theorem.md C4) holds with these widths.
    pub min_honest_dkg_dealers: usize,
}

/// Why a parameter profile does not cover a validator set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SetupError {
    /// `n >= 3f + 1` fails, or `n` exceeds the evaluation domain.
    Shape,
    /// The noise budget of the profile covers at most `max_f` malicious Prep dealers.
    TooManyFaults { f: usize, max_f: usize },
    /// The profile needs at least `need` honest DKG dealers; `n - 2f` is `have`.
    TooFewHonestDealers { have: usize, need: usize },
    /// The modulus is below the range in which the V3S check proves a norm for one of the
    /// dealings (`v3s::modulus_covers`).
    ModulusBelowDetectionRange,
}

impl C1Params {
    /// The profile of params.md §3 with the release budget lowered from 2^40 to 2^36, so that
    /// the decryption-noise budget holds at the slack the V3S proof actually gives
    /// (IMPLEMENTATION_NOTES §2.2). `q = 2^61 - 139263`. Sizes are those of params.md §4.
    pub const P_R4096: Self = Self {
        name: "P-R4096",
        d: 4096,
        q: 0x1fff_ffff_fffd_e001,
        q_bits: 61,
        beta_bits: 49,
        sigma_s_deal: 6.324_555_320_336_759, // 4 * sqrt(2.5)
        sigma_p_deal: 142_401_000_000.0,     // 2^37.05, the least width for (C4) at 2^36 releases
        sigma_p_prime_deal: 6_790_939_566.0, // 2^32 * sqrt(2.5)
        sigma_r: 1.0,
        nu_u1: 33,
        nu_u2: 5,
        nu_v: 56,
        log2_releases: 36,
        gamma_dec: 12.6,
        gamma_key: 12.6,
        max_f: 33,
        min_honest_dkg_dealers: 34,
    };

    /// params.md §3 exactly as written (release budget 2^40, slack budget 8). Kept to measure
    /// its margin; not used by the protocol tests.
    pub const P_R4096_SPEC_Q40: Self = Self {
        name: "P-R4096-spec-Q40",
        sigma_p_deal: 568_979_464_215.0, // 2^39.05
        log2_releases: 40,
        gamma_dec: 8.0,
        ..Self::P_R4096
    };

    /// Derived for `n = 2000, f = 666` (IMPLEMENTATION_NOTES §5). `q = 2^62 - 65535`.
    pub const P_R4096_N2000: Self = Self {
        name: "P-R4096-N2000",
        d: 4096,
        q: 0x3fff_ffff_ffff_0001,
        q_bits: 62,
        beta_bits: 50,
        sigma_s_deal: 6.324_555_320_336_759,
        sigma_p_deal: 19_938_100_000.0, // 2^34.21, the least width for (C4) at 2^30 releases
        sigma_p_prime_deal: 9_603_838_836.0, // 2^32.5 * sqrt(2.5)
        sigma_r: 1.0,
        nu_u1: 33,
        nu_u2: 2,
        nu_v: 57,
        log2_releases: 30,
        gamma_dec: 12.6,
        gamma_key: 12.6,
        max_f: 666,
        min_honest_dkg_dealers: 667,
    };

    /// Derived for a committee of four, `n = 4, f = 1` (params.md §7.6). Everything is
    /// `P_R4096` except the three figures that depend on the committee: `max_f = 1`, two honest
    /// DKG dealers (`n - 2f`), and the mask width, the least that meets (C4) with two honest DKG
    /// dealers (`docs/c1/v2/scripts/small_profiles.py`). The trapdoor secret is narrower with
    /// fewer honest dealers, so (C4) leaves less room for the hint term than at `n = 100` and the
    /// masks are wider. Sizes of keys, ciphertexts and release messages are `P_R4096`'s.
    pub const P_R4096_N4: Self = Self {
        name: "P-R4096-N4",
        sigma_p_deal: 226_279_000_000.0, // 2^37.72, the least width for (C4) with 2 honest DKG dealers
        max_f: 1,
        min_honest_dkg_dealers: 2,
        ..Self::P_R4096
    };

    /// Derived for a committee of seven, `n = 7, f = 2`, as [`Self::P_R4096_N4`] with three
    /// honest DKG dealers.
    pub const P_R4096_N7: Self = Self {
        name: "P-R4096-N7",
        sigma_p_deal: 182_306_000_000.0, // 2^37.41, the least width for (C4) with 3 honest DKG dealers
        max_f: 2,
        min_honest_dkg_dealers: 3,
        ..Self::P_R4096
    };

    /// The profiles with a security claim, each with the one `(n, f)` it was derived for.
    pub const PROFILES: [(Self, usize, usize); 4] = [
        (Self::P_R4096_N4, 4, 1),
        (Self::P_R4096_N7, 7, 2),
        (Self::P_R4096, 100, 33),
        (Self::P_R4096_N2000, 2000, 666),
    ];

    /// Degree-256 copy of `P_R4096` for fast protocol tests. Not a security profile, so it
    /// accepts every `(n, f)`.
    pub const TOY_D256: Self = Self {
        name: "TOY-D256",
        d: 256,
        max_f: usize::MAX,
        min_honest_dkg_dealers: 0,
        ..Self::P_R4096
    };

    #[inline]
    pub const fn beta(&self) -> u64 {
        1u64 << self.beta_bits
    }

    /// `M = ceil((q - 1) / (2 beta))`, the bound on `|c0|`.
    #[inline]
    pub const fn m_decomp(&self) -> u64 {
        (self.q - 1).div_ceil(2 * self.beta())
    }

    #[inline]
    pub const fn ring_elem_bytes(&self) -> usize {
        (self.d * self.q_bits as usize).div_ceil(8)
    }

    /// Whether `q` is inside the range of the detection lemma for the three dealings
    /// `(s', s)`, `(p0, p1)` and `p3`, so that a dealing that passes V3S has the norm
    /// `v3s::proven_norm` (theorem.md Lemma D).
    pub fn modulus_covers_dealings(&self) -> bool {
        [
            (2 * self.d, self.sigma_s_deal),
            (2 * self.d, self.sigma_p_deal),
            (self.d, self.sigma_p_prime_deal),
        ]
        .iter()
        .all(|&(dim, sigma)| crate::v3s::modulus_covers(self.q, V3S_ROWS, dim, sigma))
    }

    /// `rho_a || rho_t || b`, with `b` at full precision.
    #[inline]
    pub const fn mpk_bytes(&self) -> usize {
        64 + self.ring_elem_bytes()
    }

    /// Packed `(u0, u1, u2, v)`.
    #[inline]
    pub const fn ct_kem_bytes(&self) -> usize {
        let d = self.d;
        let qb = self.q_bits as usize;
        let bits = d * qb
            + d * (qb - self.nu_u1 as usize)
            + d * (qb - self.nu_u2 as usize)
            + KEM_MSG_BITS * (qb - self.nu_v as usize);
        bits.div_ceil(8)
    }
}

/// Smoothing parameter of `Z` in standard-deviation units at `eps = 2^-128`:
/// `sqrt(ln(2 (1 + 1/eps)) / pi) / sqrt(2 pi)`.
pub const ETA_Z_SIGMA: f64 = 2.128_5;

/// The bound on the smoothing parameter of `Z^n` in standard-deviation units at
/// `eps = 2^-128`: `sqrt(ln(2 n (1 + 1/eps)) / pi) / sqrt(2 pi)` (theorem.md §0).
pub fn eta_zn(n: usize) -> f64 {
    let ln = (2.0 * n as f64).ln() + 128.0 * std::f64::consts::LN_2;
    (ln / std::f64::consts::PI).sqrt() / (2.0 * std::f64::consts::PI).sqrt()
}

/// Largest Gram-Schmidt norm, over `sqrt(q)`, of an identity trapdoor that the reduction of
/// the secrecy theorem accepts (theorem.md condition (C2)). The generated degree-4096 basis of
/// test R-12 measures 1.196.
pub const NTRU_GS_BOUND: f64 = 1.24;

impl C1Params {
    /// Width of a dealt secret given its V3S proof: `sigma_deal / sqrt(2.5)` (theorem.md
    /// Lemma L, with the blinding width of `v3s::sigma_y`).
    pub fn post_proof_width(sigma_deal: f64) -> f64 {
        sigma_deal / 2.5f64.sqrt()
    }

    /// The bound `B_hint` on `s_1(sum_i M(c_i)^T M(c_i))` over the release budget, which fails
    /// with probability at most `2^-128`: `Q d (2M + 1)^2 / 12 (1 + delta)` with
    /// `d exp(-Q (delta - ln(1 + delta))) = 2^-128` (theorem.md Lemma B).
    pub fn b_hint(&self) -> f64 {
        let q_rel = 2f64.powi(self.log2_releases as i32);
        let target = 128.0 * std::f64::consts::LN_2 + (self.d as f64).ln();
        let (mut lo, mut hi) = (0.0f64, 1.0f64);
        for _ in 0..200 {
            let mid = 0.5 * (lo + hi);
            if q_rel * (mid - mid.ln_1p()) < target {
                lo = mid;
            } else {
                hi = mid;
            }
        }
        let m = (2 * self.m_decomp() + 1) as f64;
        q_rel * self.d as f64 * m * m / 12.0 * (1.0 + hi)
    }

    /// The RLWE width `sigma_0` that the Hint-RLWE reduction reaches with these widths
    /// (theorem.md condition (C4)): `1 / sigma_0^2 = 2 (1 / sigma_s^2 + B_hint / sigma~_p^2)`
    /// with `sigma_s^2` the sum over `min_honest_dkg_dealers` honest dealers and
    /// `sigma~_p^2 = sigma'_p^2 - sigma'_p'^2`. The condition is `sigma_0 >= sqrt(2) eta(Z^d)`.
    pub fn hint_rlwe_sigma0(&self) -> f64 {
        let s = Self::post_proof_width(self.sigma_s_deal);
        let p = Self::post_proof_width(self.sigma_p_deal);
        let pp = Self::post_proof_width(self.sigma_p_prime_deal);
        let inv = 2.0
            * (1.0 / (self.min_honest_dkg_dealers as f64 * s * s)
                + self.b_hint() / (p * p - pp * pp));
        inv.sqrt().recip()
    }
}

/// A deployment: the parameter set and the validator set shape.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Setup {
    pub params: C1Params,
    pub n: usize,
    /// Byzantine bound, `n >= 3f + 1`.
    pub f: usize,
    pub chain_id: u64,
    pub epoch: u64,
    /// Round length, pool stock, sessions per block and retry delay of the chain
    /// (`chain::ChainParams`).
    pub chain: crate::chain::ChainParams,
    /// Mechanism switches. Every switch is on outside `cfg(test)`.
    pub mech: Mech,
}

impl Setup {
    /// A setup whose `(n, f)` the profile's analysis covers.
    pub fn try_new(params: C1Params, n: usize, f: usize) -> Result<Self, SetupError> {
        if n <= 3 * f || n >= 2048 {
            return Err(SetupError::Shape);
        }
        if f > params.max_f {
            return Err(SetupError::TooManyFaults {
                f,
                max_f: params.max_f,
            });
        }
        if n - 2 * f < params.min_honest_dkg_dealers {
            return Err(SetupError::TooFewHonestDealers {
                have: n - 2 * f,
                need: params.min_honest_dkg_dealers,
            });
        }
        if !params.modulus_covers_dealings() {
            return Err(SetupError::ModulusBelowDetectionRange);
        }
        Ok(Self::outside_profile(params, n, f))
    }

    /// As [`Self::try_new`]; panics if the profile does not cover `(n, f)`.
    pub fn new(params: C1Params, n: usize, f: usize) -> Self {
        match Self::try_new(params, n, f) {
            Ok(s) => s,
            Err(e) => panic!("{} does not cover n = {n}, f = {f}: {e:?}", params.name),
        }
    }

    /// A setup with any `(n, f)` of the right shape. The profile's noise budget and its
    /// Hint-RLWE condition were derived for other values, so this carries no security claim.
    /// For tests and measurements of the mechanics at a real ring size.
    pub fn outside_profile(params: C1Params, n: usize, f: usize) -> Self {
        assert!(n > 3 * f, "need n >= 3f + 1");
        assert!(
            n < 2048,
            "evaluation domain supports at most 2047 validators"
        );
        Self {
            params,
            n,
            f,
            chain_id: 1,
            epoch: 0,
            chain: crate::chain::ChainParams::DEFAULT,
            mech: Mech::ALL_ON,
        }
    }

    /// Sharing degree. Spec §1: `t - 1 = f`.
    #[inline]
    pub fn degree(&self) -> usize {
        if self.mech.on(Mechanism::DegreeF) {
            self.f
        } else {
            2 * self.f
        }
    }

    /// Number of signed values that must lie on one polynomial before it is accepted (vk, ω, ζ).
    #[inline]
    pub fn agree_min(&self) -> usize {
        if self.mech.on(Mechanism::AgreementQuorum) {
            2 * self.f + 1
        } else {
            2 * self.f
        }
    }

    /// Consensus quorum: the smallest `Q` with `2Q - n >= f + 1`. Equals `2f + 1` at `n = 3f + 1`.
    #[inline]
    pub fn quorum(&self) -> usize {
        (self.n + self.f + 2) / 2
    }

    /// Signed echoes of one `w` digest that a validator needs before it sends ζ for a pool:
    /// `n - f`. Two sets of `n - f` validators share `n - 2f >= f + 1` members, so with at most
    /// `f` corrupt one honest validator would have echoed both digests, and an honest validator
    /// echoes one digest per pool. The `n - f` honest validators reach the number alone.
    #[inline]
    pub fn echo_quorum(&self) -> usize {
        self.n - self.f
    }

    /// Prep committee of pool `pool`: `2f + 1` validators, round-robin from `pool mod n`. At
    /// least `f + 1` of them are honest.
    pub fn committee(&self, pool: u64) -> Vec<usize> {
        let start = (pool % self.n as u64) as usize;
        (0..2 * self.f + 1).map(|j| (start + j) % self.n).collect()
    }

    /// The smallest qualified set that makes a pool usable: `f + 1` dealers, so that at least
    /// one qualified dealer is honest whatever the timing of the Prep session was.
    #[inline]
    pub fn prep_min_qualified(&self) -> usize {
        if self.mech.on(Mechanism::PrepHonestDealerQuorum) {
            self.f + 1
        } else {
            1
        }
    }

    /// Projections per V3S proof ([`V3S_ROWS`]).
    #[inline]
    pub fn v3s_rows(&self) -> usize {
        if self.mech.on(Mechanism::V3sRows384) {
            V3S_ROWS
        } else {
            8
        }
    }

    /// Masked combinations of a dealing proof (`t1`) for a dealing of `coords` committed
    /// coordinates per party: [`crate::v3s::masked_combinations`] at this setup's `n`, sharing
    /// degree and modulus. It is part of the shape of every proof, and every validator
    /// computes it from the setup alone.
    pub fn masked_combinations(&self, coords: usize) -> usize {
        if !self.mech.on(Mechanism::MaskedCombinations) {
            return 0;
        }
        crate::v3s::masked_combinations(
            self.n,
            self.degree(),
            self.params.q,
            coords,
            crate::v3s::COMBINATION_TAIL_BITS,
        )
    }

    /// Releases one master key is budgeted for (theorem.md C4): the chain assigns at most this
    /// many pools to heights under one master key (`chain::ChainState`, Rule 3), and an honest
    /// validator sends ζ only on an assigned pool.
    ///
    /// The bound of theorem.md is in the number of pools for which any honest validator sends
    /// a ζ: one honest ζ and the `f` shares of the corrupt validators already determine the
    /// released key, a hint on the long-term secret. A count kept by each validator does not
    /// bound that number: with the network's help different validators spend their counts on
    /// different heights, up to `(n - f)` times the budget. The chain's count does: it is a
    /// function of the decided blocks, the same at every validator, and a pool is assigned at
    /// most once (consistency-liveness.md, Lemma I (I6)).
    #[inline]
    pub fn release_budget(&self) -> u64 {
        1u64 << self.params.log2_releases.min(63)
    }

    /// Bound of `KeyValid` on `||z3||_2`: `f` committee dealers at `gamma_key` times the honest
    /// norm of a `p3` dealing plus `f + 1` honest ones (params.md §7.3, `B_3`).
    pub fn b_3(&self) -> f64 {
        let p = &self.params;
        let worst = (self.f as f64) * p.gamma_key + 1.5 * ((self.f + 1) as f64).sqrt();
        worst * p.sigma_p_prime_deal * (p.d as f64).sqrt()
    }

    /// The three bounds of `KeyValid`.
    pub fn key_bounds(&self) -> crate::ibe::KeyBounds {
        crate::ibe::KeyBounds {
            b_z: self.b_z(),
            c0_inf: self.params.m_decomp(),
            b_3: self.b_3(),
        }
    }

    /// Euclidean bound of `KeyValid`. It covers `f` committee dealers at `gamma_key` times the
    /// honest norm plus `f + 1` honest dealers, the `c1` part of the first block and `c0`.
    pub fn b_z(&self) -> f64 {
        let p = &self.params;
        let d = p.d as f64;
        let worst = (self.f as f64) * p.gamma_key + 1.5 * ((self.f + 1) as f64).sqrt();
        let l_p = worst * p.sigma_p_deal * d.sqrt();
        let l_p3 = self.b_3();
        let c1 = (p.beta() as f64) * 0.5 * d.sqrt();
        let c0 = (p.m_decomp() as f64) * d.sqrt();
        // z_full0 = p0 + s' c0 + c1, z1 = p1 + s c0; the s-terms are below 2^-10 of l_p.
        // ||(p0, p1)|| <= sqrt(2) l_p, and c1 may be aligned with it (the malicious dealers'
        // part can sit in p0 alone, with the sign pattern of c1): the first two blocks are
        // bounded by the triangle inequality, (sqrt(2) l_p + c1)^2, not by a typical cross term.
        let masks = 2f64.sqrt() * l_p + c1;
        1.01 * (masks * masks + c0 * c0 + l_p3 * l_p3).sqrt()
    }
}

/// Mechanisms of the v2 design that the regression tests switch off one at a time to show that
/// each test fails without its mechanism. The switches exist only under `cfg(test)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum Mechanism {
    /// Sharing degree `f` (off: `2f`, v1's threshold).
    DegreeF = 1 << 0,
    /// `2f + 1` agreeing points to accept a polynomial (off: `2f`).
    AgreementQuorum = 1 << 1,
    /// Master public key from the decoded polynomial (off: interpolate the first `t`, v1).
    MpkDecode = 1 << 2,
    /// Decision certificates are verified (off: accepted as given, v1).
    VerifyDecisionCert = 1 << 3,
    /// W-certificates are verified (off: `w` taken from the message, v1).
    VerifyWCert = 1 << 4,
    /// A pool stays bound to its first identity (off: re-lockable).
    OneIdentityPerPool = 1 << 5,
    /// Pools are kept until release (off: erased on a precommit timeout, v1).
    KeepPoolOnTimeout = 1 << 6,
    /// ω and ζ only after local decision (off: ω rides on the height's own precommit).
    PreAfterDecision = 1 << 7,
    /// Vote validity ignores extensions (off: a bad extension invalidates the vote).
    VoteIgnoresExtension = 1 << 8,
    /// The combiner decodes with errors (off: plain interpolation of the first `t` shares).
    RobustCombine = 1 << 12,
    /// A pool needs `f + 1` qualified dealers (off: one is enough).
    PrepHonestDealerQuorum = 1 << 13,
    /// ω and ζ that arrive before the local decision are verified before they are buffered
    /// (off: buffered under the claimed signer, first message wins).
    VerifyBeforeBuffer = 1 << 14,
    /// ω is sent when decision and pool are both present, whichever comes last (off: only at
    /// the moment of decision).
    LateOmega = 1 << 15,
    /// A V3S proof has 384 projections (off: 8, so that a test can find by trial a challenge
    /// under which shares that are not on one polynomial pass).
    V3sRows384 = 1 << 16,
    /// ζ only for a `w` whose digest a quorum of validators echoed (off: for the first
    /// W-certificate the validator verifies).
    EchoQuorum = 1 << 17,
    /// A dealing proof has the masked combinations (off: none, so that a test can build a
    /// dealing whose accepted shares are not on one polynomial).
    MaskedCombinations = 1 << 19,
    /// ω, echo and ζ of a decided height are sent again while the validator has no key for it,
    /// and a repeated ω is answered with the key or the W-certificate (off: every message is
    /// sent once).
    Retransmit = 1 << 18,
    /// A height whose key is not on chain `T` blocks after its latest assignment is given
    /// another pool (off: one pool per height, for good).
    RetryPool = 1 << 20,
    /// A validator that closed a session without a dealer's share asks for the envelope again,
    /// and a dealer sends it again (off: a share missing at the close is missing for good).
    LateEnvelope = 1 << 21,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Mech {
    #[cfg(test)]
    off: u32,
}

impl Mech {
    pub const ALL_ON: Self = Self {
        #[cfg(test)]
        off: 0,
    };

    #[inline]
    pub fn on(&self, _m: Mechanism) -> bool {
        #[cfg(test)]
        {
            self.off & (_m as u32) == 0
        }
        #[cfg(not(test))]
        {
            true
        }
    }

    #[cfg(test)]
    pub fn without(mut self, m: Mechanism) -> Self {
        self.off |= m as u32;
        self
    }
}
