//! Actively secure dealer-free ML-KEM-768 key generation with identifiable abort.
//!
//! Supports three generation regimes under one verified protocol engine:
//! 1. Unpacked (`w = 1`, single key or batch of `K` keys): local NTT and `Â ∘ ŝ + ê`
//!    at degree `f < n/3`, RS-decoded public-key collection, `GF(3329^11)` batch `ek` check,
//!    and consistent batch `ek` hash echo.
//! 2. Batched packed pool (`w > 1`, `K` keys in SIMD chunks of `w` keys):
//!    inter-key SIMD bit generation, local CBD and local NTT, degree reduction `D + w - 1 -> D`,
//!    fixed seed-independent `w x w` transpose `T` into intra-key packed storage shares
//!    (so each slot key releases independently in `ceil((ceil(768/w) + ceil(32/w))*12/8)` bytes),
//!    and multiplication-friendly `t̂_k = Â_k ∘ ŝ_k + ê_k` across distinct per-key seeds `rho_k`.
//! 3. Single-key packed (`w > 1`, `K = 1`): 2-evaluation `(U_m(α_i), C_m(α_i))` square dissemination
//!    with verified single-key fused transform pairs, retained so single-key vs batched-pool
//!    costs can be measured side-by-side.
//!
//! Active checks (all executed before accepting `ek`, with bit/transform checks completed
//! before `t̂` is opened to prevent selective-abort key bias):
//! - Commit-reveal public coins (`SHA3-256` commitments, catching non-openers / bad openers).
//! - 11-way masked linear sacrifice check (`3329^-11 < 2^-128.7`) on every dealer's random
//!   sharings, zero-slot masks, and reduction/transpose pairs.
//! - 2-element `(U_m, C_m)` collector dissemination + degree-`<= (w - 1)` check +
//!   `U_m * C_m = 1_active` zero-slot algebra check + Goyal-Song (CRYPTO 2020) sublinear
//!   dimension-reduced inner-product verification over `GF(3329^11)` proving `x_m^2 = C_m^2`
//!   at final degree `D <= |H| - 1` (zero adversarial slack).
//! - Bilinear `(theta, psi)` check in `GF(3329^11)^2` at degree `<= D + w - 1 <= |H| - 1`
//!   verifying degree reductions and inter-to-intra transpose openings.
//! - Degree-`<= (D + w - 1)` extension-field check `Psi_t̂` proving every published `ek_k`
//!   matches `Â_k ∘ ŝ_k + ê_k` of the stored `dk` shares, plus consistent batch `ek` hash echo.
use crate::{
    Params,
    ext::{EXT_BYTES, EXT_DEG, Ext},
    field::{Buffer, F, Q, zeros},
    release::Share,
    ring::{self, Matrix, ZTag},
    sharing::{
        Code, dot_base_ext, interpolate, multiply, parties, public_share_from_basis, random,
        rs_decode_row_f, slots, vandermonde_extractor,
    },
    traffic::{Network, Traffic, Transcript},
};
use pqtr_core::{Hash, sha3_256, shake256};
use std::sync::LazyLock;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

static ROOT_INV: LazyLock<[F; Q as usize]> = LazyLock::new(|| {
    let mut t = [F(0); Q as usize];
    for c in 1..=Q / 2 {
        t[(F(c) * F(c)).0 as usize] = F(c).inv();
    }
    t
});

#[inline]
pub(crate) fn canonical_root_inv(y: F) -> Option<F> {
    if y == F(0) {
        return None;
    }
    let inv = ROOT_INV[y.0 as usize];
    (inv != F(0)).then_some(inv)
}

#[inline]
fn sign_to_bit(sign: F) -> F {
    (sign + F(1)) * F(1665)
}

/// Configuration flags for the active verification checks.
/// All checks are enabled in production (`CheckConfig::ALL`); tests disable individual
/// flags to prove that every check is non-vacuous and required to stop its target attack.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CheckConfig {
    pub verify_deals: bool,
    pub verify_king_polynomials: bool,
    pub verify_bit_squares: bool,
    pub verify_transform: bool,
    pub verify_ek_consistency: bool,
    pub verify_ek_echo: bool,
}

impl CheckConfig {
    pub const ALL: Self = Self {
        verify_deals: true,
        verify_king_polynomials: true,
        verify_bit_squares: true,
        verify_transform: true,
        verify_ek_consistency: true,
        verify_ek_echo: true,
    };
}

impl Default for CheckConfig {
    fn default() -> Self {
        Self::ALL
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AbortReason {
    CoinCommitMismatch,
    InsufficientHonestLiveness,
    MalformedDealDegree,
    NonZeroMaskSlot,
    TransformPairMismatch,
    InvalidKingSquareOpening,
    InvalidKingPolynomialDegree,
    BitRootInverseMismatch,
    BitSquareCheckFailed,
    TransformCheckFailed,
    PublicKeyMismatch,
    PublicKeyEquivocation,
}

/// Identifiable-abort report naming the exact check that halted the batch and a non-empty,
/// sorted list of provably Byzantine validator indices (`culprits`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AbortReport {
    pub reason: AbortReason,
    pub culprits: Vec<usize>,
}

impl AbortReport {
    fn single(reason: AbortReason, culprit: usize) -> Self {
        Self {
            reason,
            culprits: vec![culprit],
        }
    }

    fn many(reason: AbortReason, mut culprits: Vec<usize>) -> Self {
        culprits.sort_unstable();
        culprits.dedup();
        assert!(!culprits.is_empty(), "identifiable abort requires >= 1 culprit");
        Self { reason, culprits }
    }
}

/// Programmable Byzantine deviations for testing active security, identifiable abort,
/// player elimination, and check non-vacuity.
#[derive(Clone, Debug)]
pub enum ByzantineFault {
    /// Validator commits to a coin share and refuses to open (or opens wrong salt).
    BadCoinReveal { party: usize },
    /// Validator drops out completely during generation (sends missing/zero shares).
    SilentValidator { party: usize },
    /// Dealer distributes shares that do not lie on a degree-`<= D` polynomial.
    MalformedRandomDeal { dealer: usize },
    /// Dealer distributes a degree-`2D` "zero-slot mask" whose slot 0 is `delta != 0`.
    NonZeroSlotMaskDeal { dealer: usize, delta: F },
    /// Dealer distributes a reduction/transpose pair `(R, R_out)` with `R_out != L(R)`.
    MismatchedTransformPair { dealer: usize, delta: F },
    /// Validator sends a corrupted share `+ delta` of `[x^2 + o]_{2D}` to the square collector.
    CorruptSquareShareToKing { sender: usize, row: usize, delta: F },
    /// Collector announces a quadratic non-residue square (previously triggered an `assert!` panic).
    KingAnnounceNonResidue { king: usize },
    /// Collector sends wrong `(u, c)` root/inverse values (e.g. `u * c != 1` or `c^2 != x^2`) to bias bits.
    KingBadBitRoot { king: usize, bad_u: F, bad_c: F },
    /// Collector falsely claims an active nonzero slot had `x^2 = 0`.
    KingFakeZeroSlot { king: usize },
    /// Collector sends inconsistent (degree `> w - 1`) evaluations of `U_m` to different validators.
    KingInconsistentEval { king: usize },
    /// Collector corrupts the degree-reduction / transpose difference polynomial by `delta`.
    KingCorruptTransform { king: usize, delta: F },
    /// Validator sends a corrupted share `+ delta` during public-key `t̂` collection.
    CorruptEkShareToKing { sender: usize, delta: F },
    /// Collector shifts coefficient `coeff` of `ek[key_idx]` by `delta != 0` (no matching `dk`).
    KingCorruptEk {
        king: usize,
        key_idx: usize,
        coeff: usize,
        delta: F,
    },
    /// Collector equivocates on `ek[key_idx]`, sending altered `ek` to odd-indexed validators.
    KingEquivocateEk { king: usize, key_idx: usize },
}

#[derive(Clone, Default, Debug)]
pub struct GenOptions {
    pub checks: CheckConfig,
    pub faults: Vec<ByzantineFault>,
    pub record_transcript: bool,
    pub with_z_tag: bool,
    pub disseminate_full_ek: bool,
    /// Optional deterministic hook overriding secret bit-candidates `x` (for statistical tests).
    pub fixed_x_seed: Option<[u8; 32]>,
}

/// One generated ML-KEM-768 key entry inside a batch.
pub struct GeneratedKey {
    pub ek: [u8; 1184],
    pub z_tag: Option<ZTag>,
    pub shares: Vec<Share>,
}

/// Output of an actively verified key-generation batch of `keys.len()` keys.
pub struct BatchGenerated {
    pub keys: Vec<GeneratedKey>,
    /// Per-validator view of the accepted batch `ek` commitment hash (identical across all
    /// honest validators when `verify_ek_echo` is enabled).
    pub validator_ek_hashes: Vec<Hash>,
    pub traffic: Traffic,
    pub transcript: Option<Transcript>,
}

/// Output of `generate_with_elimination`, recording any Byzantine validators caught and
/// eliminated across aborted attempts before the clean batch succeeded, plus the final
/// `Params` used (which falls back to `w = 1` unpacked if packed liveness is exceeded).
pub struct ResilientBatchGenerated {
    pub effective_params: Params,
    pub active_validators: Vec<usize>,
    pub slashed_culprits: Vec<usize>,
    pub batch: BatchGenerated,
}

impl Params {
    /// Actively secure generation of a batch of `rhos.len()` ML-KEM-768 keys.
    /// When `self.w > 1` and `rhos.len() > 1`, automatically uses inter-key SIMD generation
    /// with fixed-transpose conversion to intra-key packed shares.
    pub fn generate_batch_active(
        self,
        rhos: &[[u8; 32]],
        opts: &GenOptions,
    ) -> Result<BatchGenerated, AbortReport> {
        assert!(!rhos.is_empty(), "batch must request at least one key");
        // Check silent-validator liveness budget up front.
        let mut silent: Vec<usize> = opts
            .faults
            .iter()
            .filter_map(|f| match *f {
                ByzantineFault::SilentValidator { party } if party < self.n => Some(party),
                _ => None,
            })
            .collect();
        silent.sort_unstable();
        silent.dedup();
        if silent.len() > self.silent_bound() {
            return Err(AbortReport::many(
                AbortReason::InsufficientHonestLiveness,
                silent,
            ));
        }

        // Coin-reveal check (models authenticated commit-reveal coin ceremony).
        let bad_coin: Vec<usize> = opts
            .faults
            .iter()
            .filter_map(|f| match *f {
                ByzantineFault::BadCoinReveal { party } if party < self.n => Some(party),
                _ => None,
            })
            .collect();
        if !bad_coin.is_empty() {
            return Err(AbortReport::many(AbortReason::CoinCommitMismatch, bad_coin));
        }

        let mut net = Network::with_transcript(self.n, opts.record_transcript);
        net.stats.keys_generated = rhos.len();

        let keys = if self.w == 1 {
            self.run_unpacked_batch(rhos, opts, &mut net)?
        } else if rhos.len() == 1 && !opts.with_z_tag {
            vec![self.run_single_packed_active(rhos[0], opts, &mut net)?]
        } else {
            self.run_interkey_packed_batch(rhos, opts, &mut net)?
        };

        if opts.disseminate_full_ek {
            net.record_ek_dissemination(rhos.len());
        }

        // Final consistent batch `ek` hash echo across all `n` validators.
        let validator_ek_hashes = self.verify_batch_ek_echo(&keys, opts, &mut net)?;

        Ok(BatchGenerated {
            keys,
            validator_ek_hashes,
            traffic: net.stats,
            transcript: net.transcript,
        })
    }

    /// Actively secure generation with automatic player elimination and unpacked liveness fallback
    /// (L9 §2.5 & §4.2 (P)): if a batch aborts, slashes all identified `culprits`; if more than
    /// `n - 2D - 1` validators are silent in packed mode, falls back to unpacked `w = 1`
    /// (which remains live against all `f` faults).
    pub fn generate_with_elimination(
        self,
        rhos: &[[u8; 32]],
        opts: &GenOptions,
    ) -> Result<ResilientBatchGenerated, AbortReport> {
        let mut slashed = Vec::<usize>::new();
        let mut cur_opts = opts.clone();
        let mut cur_params = self;

        loop {
            match cur_params.generate_batch_active(rhos, &cur_opts) {
                Ok(batch) => {
                    let active_validators: Vec<usize> = (0..cur_params.n)
                        .filter(|i| !slashed.contains(i))
                        .collect();
                    return Ok(ResilientBatchGenerated {
                        effective_params: cur_params,
                        active_validators,
                        slashed_culprits: slashed,
                        batch,
                    });
                }
                Err(report) => {
                    if report.reason == AbortReason::InsufficientHonestLiveness && cur_params.w > 1
                    {
                        // Packed generation liveness exceeded -> record silent culprits & fall back to w = 1.
                        for &c in &report.culprits {
                            if !slashed.contains(&c) {
                                slashed.push(c);
                            }
                        }
                        slashed.sort_unstable();
                        if slashed.len() > self.f {
                            return Err(report);
                        }
                        cur_params = Params::new(self.n, 1).unwrap();
                        cur_opts.faults.retain(|f| !fault_owned_by(f, &slashed));
                        continue;
                    }
                    for &c in &report.culprits {
                        if !slashed.contains(&c) {
                            slashed.push(c);
                        }
                    }
                    slashed.sort_unstable();
                    if slashed.len() > self.f {
                        return Err(report);
                    }
                    // Strip eliminated Byzantine validators' remaining faults and re-run on clean roster.
                    cur_opts.faults.retain(|f| !fault_owned_by(f, &slashed));
                }
            }
        }
    }

    // =========================================================================
    // 1. UNPACKED BATCH (`w = 1`, degree `f < n / 3`)
    // =========================================================================
    fn run_unpacked_batch(
        self,
        rhos: &[[u8; 32]],
        opts: &GenOptions,
        net: &mut Network,
    ) -> Result<Vec<GeneratedKey>, AbortReport> {
        let k_keys = rhos.len();
        let low = Code::new(self.n, 1, self.d);
        let bits_per_key = if opts.with_z_tag {
            4 * (1536 + 256) + 256
        } else {
            4 * 1536 + 256
        };
        let total_bits = k_keys * bits_per_key;

        let all_bits = self.sample_and_verify_bits(&low, total_bits, opts, net)?;

        // Local CBD, NTT, and Â_k ∘ ŝ_k + ê_k per key on each validator's column!
        let n = self.n;
        let mut s_hat_all = zeros(k_keys * 768 * n);
        let mut t_hat_all = zeros(k_keys * 768 * n);
        let mut z_bytes_all = zeros(k_keys * 32 * n);
        let mut tz_hat_all = zeros(if opts.with_z_tag { k_keys * 256 * n } else { 0 });

        for (key_idx, &rho) in rhos.iter().enumerate() {
            let bit_off = key_idx * bits_per_key * n;
            let key_bits = &all_bits[bit_off..bit_off + bits_per_key * n];

            let mut se = zeros(1536 * n);
            cbd2_from_bits(&key_bits[..4 * 1536 * n], &mut se, n);
            ring::ntt_strided(&mut se, n);

            let matrix = Matrix::expand(rho);
            let s_slice = &se[..768 * n];
            let e_slice = &se[768 * n..];
            s_hat_all[key_idx * 768 * n..(key_idx + 1) * 768 * n].copy_from_slice(s_slice);

            let t_dst = &mut t_hat_all[key_idx * 768 * n..(key_idx + 1) * 768 * n];
            t_dst.copy_from_slice(e_slice);
            add_matrix_product_strided(&matrix, s_slice, t_dst, n);

            let z_bit_off = if opts.with_z_tag {
                4 * 1792 * n
            } else {
                4 * 1536 * n
            };
            let z_bits = &key_bits[z_bit_off..z_bit_off + 256 * n];
            pack_z_bytes_from_bits(
                z_bits,
                &mut z_bytes_all[key_idx * 32 * n..(key_idx + 1) * 32 * n],
                n,
            );

            if opts.with_z_tag {
                let mut ez = zeros(256 * n);
                cbd2_from_bits(&key_bits[4 * 1536 * n..4 * 1792 * n], &mut ez, n);
                let mut bz = zeros(256 * n);
                bz.copy_from_slice(z_bits);
                ring::ntt_strided(&mut ez, n);
                ring::ntt_strided(&mut bz, n);
                let a_z = ZTag::expand_a(rho);
                let tz_dst = &mut tz_hat_all[key_idx * 256 * n..(key_idx + 1) * 256 * n];
                tz_dst.copy_from_slice(&ez);
                add_ztag_product_strided(&a_z, &bz, tz_dst, n);
            }
        }

        // Gather t̂ (and optional t̂_z) at rotating kings; RS-decode degree f < n/3!
        let pub_rows = k_keys * if opts.with_z_tag { 1024 } else { 768 };
        net.stats.elements.public_key += net.openings(pub_rows, 1);

        let xs = parties(n);
        let target = slots(1);
        let mut out_keys = Vec::with_capacity(k_keys);
        let mut announced_t = zeros(k_keys * 768);

        for key_idx in 0..k_keys {
            let king_for_key = key_idx % n;
            let t_rows = &t_hat_all[key_idx * 768 * n..(key_idx + 1) * 768 * n];
            for c in 0..768 {
                let mut submitted = t_rows[c * n..(c + 1) * n].to_vec();
                for fault in &opts.faults {
                    if let ByzantineFault::CorruptEkShareToKing { sender, delta } = *fault
                        && sender < n
                        && c == 0
                    {
                        submitted[sender] = submitted[sender] + delta;
                    }
                }
                let val = if opts.checks.verify_ek_consistency {
                    match rs_decode_row_f(&xs, self.d + 1, &target, &submitted) {
                        Some((vals, bad_senders)) => {
                            if !bad_senders.is_empty() {
                                return Err(AbortReport::many(
                                    AbortReason::PublicKeyMismatch,
                                    bad_senders,
                                ));
                            }
                            vals[0]
                        }
                        None => {
                            return Err(AbortReport::single(
                                AbortReason::PublicKeyMismatch,
                                king_for_key,
                            ));
                        }
                    }
                } else {
                    // Without RS/consistency check, king interpolates first d+1 shares blindly.
                    low.reveal(&submitted)[0]
                };
                announced_t[key_idx * 768 + c] = val;
            }

            // Apply optional KingCorruptEk fault.
            for fault in &opts.faults {
                if let ByzantineFault::KingCorruptEk {
                    king,
                    key_idx: fk,
                    coeff,
                    delta,
                } = *fault
                    && king < n
                    && fk == key_idx
                    && coeff < 768
                {
                    announced_t[key_idx * 768 + coeff] =
                        announced_t[key_idx * 768 + coeff] + delta;
                }
            }
        }

        // Batched GF(3329^11) degree-f public-key check against king corruption!
        if opts.checks.verify_ek_consistency {
            net.all_to_all_bytes(32); // coin commit + reveal
            net.all_to_all_bytes(EXT_BYTES); // open [Delta_t]_f
            let challenges =
                Ext::sample_shake(b"pqtr/mpc/v1/unpacked-ek-chk", &[&rhos[0]], k_keys * 768);
            let mut delta_shares = vec![Ext::ZERO; n];
            for key_idx in 0..k_keys {
                let t_rows = &t_hat_all[key_idx * 768 * n..(key_idx + 1) * 768 * n];
                for c in 0..768 {
                    let wt = challenges[key_idx * 768 + c];
                    let ann = announced_t[key_idx * 768 + c];
                    let row = &t_rows[c * n..(c + 1) * n];
                    for i in 0..n {
                        delta_shares[i] = delta_shares[i] + wt.scale(ann - row[i]);
                    }
                }
            }
            let valid_deg = low.check_degree_ext(&delta_shares);
            let slot_val = low.reveal_ext(&delta_shares)[0];
            if !valid_deg || !slot_val.is_zero() {
                // Pinpoint offending king/key!
                for key_idx in 0..k_keys {
                    let t_rows = &t_hat_all[key_idx * 768 * n..(key_idx + 1) * 768 * n];
                    for c in 0..768 {
                        let true_v = low.reveal(&t_rows[c * n..(c + 1) * n])[0];
                        if announced_t[key_idx * 768 + c] != true_v {
                            let culprit = find_ek_king_culprit(&opts.faults, key_idx, n);
                            return Err(AbortReport::single(
                                AbortReason::PublicKeyMismatch,
                                culprit,
                            ));
                        }
                    }
                }
            }
            if let Some(ref mut tr) = net.transcript {
                tr.opened_checks.push(delta_shares);
            }
        }

        for (key_idx, &rho) in rhos.iter().enumerate() {
            let mut ek = [0u8; 1184];
            ring::encode(
                &announced_t[key_idx * 768..(key_idx + 1) * 768],
                &mut ek[..1152],
            );
            ek[1152..].copy_from_slice(&rho);

            let z_tag = opts.with_z_tag.then(|| {
                let tz_rows = &tz_hat_all[key_idx * 256 * n..(key_idx + 1) * 256 * n];
                let tz_vals: Vec<F> = tz_rows
                    .chunks_exact(n)
                    .map(|row| low.reveal(row)[0])
                    .collect();
                let mut tag_bytes = [0u8; 384];
                ring::encode(&tz_vals, &mut tag_bytes);
                ZTag(tag_bytes)
            });

            let s_rows = &s_hat_all[key_idx * 768 * n..(key_idx + 1) * 768 * n];
            let z_rows = &z_bytes_all[key_idx * 32 * n..(key_idx + 1) * 32 * n];
            let shares = (0..n)
                .map(|i| {
                    let mut data = zeros(800);
                    for c in 0..768 {
                        data[c] = s_rows[c * n + i];
                    }
                    for b in 0..32 {
                        data[768 + b] = z_rows[b * n + i];
                    }
                    Share { index: i, data }
                })
                .collect();

            out_keys.push(GeneratedKey { ek, z_tag, shares });
        }

        Ok(out_keys)
    }

    // =========================================================================
    // 2. BATCHED INTER-KEY SIMD -> INTRA-KEY TRANSPOSED PACKED GENERATION
    // =========================================================================
    fn run_interkey_packed_batch(
        self,
        rhos: &[[u8; 32]],
        opts: &GenOptions,
        net: &mut Network,
    ) -> Result<Vec<GeneratedKey>, AbortReport> {
        let Self { n, w, f, d } = self;
        let low = Code::new(n, w, d);
        let high = Code::new(n, w, d + w - 1);
        let basis_pw = interpolate(&slots(w), &parties(n));
        let num_chunks = rhos.len().div_ceil(w);

        let bits_per_chunk = if opts.with_z_tag {
            4 * (1536 + 256) + 256
        } else {
            4 * 1536 + 256
        };

        // Step A: Sample `num_chunks * bits_per_chunk` inter-key packed bit sharings in ONE
        // constant-round batch (amortizing Vandermonde bit extraction & GS20 verification across the whole pool!).
        let all_bit_rows =
            self.sample_and_verify_bits(&low, num_chunks * bits_per_chunk, opts, net)?;

        // Step B: 100% local CBD and local forward NTT per chunk!
        let reduce_rows_per_chunk = 800; // 768 `ŝ` rows + 32 `z` byte rows
        let mut sz_high_all = zeros(num_chunks * reduce_rows_per_chunk * n);
        let mut e_hat_high_all = zeros(num_chunks * 768 * n);
        let mut z_bits_high_all = zeros(if opts.with_z_tag {
            num_chunks * 256 * n
        } else {
            0
        });

        for chunk_idx in 0..num_chunks {
            let bit_rows = &all_bit_rows
                [chunk_idx * bits_per_chunk * n..(chunk_idx + 1) * bits_per_chunk * n];
            let mut se_inter = zeros(1536 * n);
            cbd2_from_bits(&bit_rows[..4 * 1536 * n], &mut se_inter, n);
            ring::ntt_strided(&mut se_inter, n);
            let (s_hat_high, e_hat_high) = se_inter.split_at(768 * n);

            let sz_dst = &mut sz_high_all
                [chunk_idx * reduce_rows_per_chunk * n..(chunk_idx + 1) * reduce_rows_per_chunk * n];
            sz_dst[..768 * n].copy_from_slice(s_hat_high);
            e_hat_high_all[chunk_idx * 768 * n..(chunk_idx + 1) * 768 * n]
                .copy_from_slice(e_hat_high);

            let z_bit_off = if opts.with_z_tag {
                4 * 1792 * n
            } else {
                4 * 1536 * n
            };
            let z_bits_high = &bit_rows[z_bit_off..z_bit_off + 256 * n];
            pack_z_bytes_from_bits(z_bits_high, &mut sz_dst[768 * n..800 * n], n);
            if opts.with_z_tag {
                z_bits_high_all[chunk_idx * 256 * n..(chunk_idx + 1) * 256 * n]
                    .copy_from_slice(z_bits_high);
            }
        }

        // Step C: Single constant-round degree reduction `D + w - 1 -> D` across ALL `num_chunks * 800` rows!
        let sz_low_all = self.reduce_degree_interkey(
            &low,
            &high,
            &basis_pw,
            &sz_high_all,
            num_chunks * reduce_rows_per_chunk,
            opts,
            net,
        )?;

        // Step D: Assemble padded `(s_blocks + z_blocks) * w` inter-key rows per chunk and run ONE
        // batched `w x w` transpose `T` across ALL `num_chunks * (s_blocks + z_blocks)` tiles!
        let s_blocks = self.outputs();
        let z_blocks = self.z_blocks();
        let tiles_per_chunk = s_blocks + z_blocks;
        let total_tiles = num_chunks * tiles_per_chunk;
        let mut padded_sz_inter = zeros(total_tiles * w * n);
        for chunk_idx in 0..num_chunks {
            let src = &sz_low_all
                [chunk_idx * reduce_rows_per_chunk * n..(chunk_idx + 1) * reduce_rows_per_chunk * n];
            let dst = &mut padded_sz_inter
                [chunk_idx * tiles_per_chunk * w * n..(chunk_idx + 1) * tiles_per_chunk * w * n];
            dst[..768 * n].copy_from_slice(&src[..768 * n]);
            dst[s_blocks * w * n..(s_blocks * w + 32) * n].copy_from_slice(&src[768 * n..800 * n]);
        }

        let all_intra_tiles = self.transpose_tiles_inter_to_intra(
            &low,
            &low,
            &basis_pw,
            &padded_sz_inter,
            total_tiles,
            opts,
            net,
        )?;

        // Step E: Multiplication-friendly `[T̂_c]_{D+w-1} = (Â ∘ [Ŝ]_D + [Ê]_{D+w-1})_c` locally per chunk,
        // followed by ONE batched zero-masked `t̂` opening & ONE `GF(3329^11)` `Psi_t̂` check across all chunks!
        let total_t_rows = num_chunks * 768;
        let mut t_inter_high_all = e_hat_high_all;
        let mut coeff_slots = vec![F(0); w];

        for (chunk_idx, rho_chunk) in rhos.chunks(w).enumerate() {
            let matrices: Vec<Matrix> = rho_chunk.iter().map(|&r| Matrix::expand(r)).collect();
            let s_hat_low = &sz_low_all[chunk_idx * reduce_rows_per_chunk * n
                ..chunk_idx * reduce_rows_per_chunk * n + 768 * n];
            let t_inter_high =
                &mut t_inter_high_all[chunk_idx * 768 * n..(chunk_idx + 1) * 768 * n];

            for row_i in 0..3 {
                for col_j in 0..3 {
                    for pair_idx in 0..128 {
                        let k0 = 2 * pair_idx;
                        let k1 = k0 + 1;
                        let gamma = ring::base_gamma(pair_idx);

                        coeff_slots.fill(F(0));
                        for (k_slot, mat) in matrices.iter().enumerate() {
                            coeff_slots[k_slot] = mat.0[3 * row_i + col_j][k0];
                        }
                        let a_k0_eval = public_share_from_basis(&basis_pw, n, w, &coeff_slots);

                        coeff_slots.fill(F(0));
                        for (k_slot, mat) in matrices.iter().enumerate() {
                            coeff_slots[k_slot] = mat.0[3 * row_i + col_j][k1];
                        }
                        let a_k1_eval = public_share_from_basis(&basis_pw, n, w, &coeff_slots);

                        let s_r0 = &s_hat_low[(256 * col_j + k0) * n..(256 * col_j + k0 + 1) * n];
                        let s_r1 = &s_hat_low[(256 * col_j + k1) * n..(256 * col_j + k1 + 1) * n];
                        let (_, t_from) = t_inter_high.split_at_mut((256 * row_i + k0) * n);
                        let (t_r0, t_rest) = t_from.split_at_mut(n);
                        let t_r1 = &mut t_rest[..n];

                        for p_idx in 0..n {
                            let ak0 = a_k0_eval[p_idx];
                            let ak1 = a_k1_eval[p_idx];
                            let bk0 = s_r0[p_idx];
                            let bk1 = s_r1[p_idx];
                            t_r0[p_idx] = t_r0[p_idx] + ak0 * bk0 + gamma * (ak1 * bk1);
                            t_r1[p_idx] = t_r1[p_idx] + ak0 * bk1 + ak1 * bk0;
                        }
                    }
                }
            }
        }

        let t_zero_masks =
            self.extract_verified_sharings(&high, f, total_t_rows, true, opts, net)?;
        let mut t_masked = zeros(total_t_rows * n);
        for (dst, (&tv, &mv)) in t_masked
            .iter_mut()
            .zip(t_inter_high_all.iter().zip(t_zero_masks.iter()))
        {
            *dst = tv + mv;
        }
        net.stats.elements.public_key += net.gather_only(total_t_rows);

        let mut announced_t_all = zeros(rhos.len() * 768);
        for (chunk_idx, rho_chunk) in rhos.chunks(w).enumerate() {
            let chunk_k = rho_chunk.len();
            let global_base = chunk_idx * w;
            for c in 0..768 {
                let global_row = chunk_idx * 768 + c;
                let king = global_row % n;
                let mut row = t_masked[global_row * n..(global_row + 1) * n].to_vec();
                for fault in &opts.faults {
                    if let ByzantineFault::CorruptEkShareToKing { sender, delta } = *fault
                        && sender < n
                        && global_row == 0
                    {
                        row[sender] = row[sender] + delta;
                    }
                }
                if opts.checks.verify_ek_consistency && !high.check_degree(&row) {
                    let true_row = &t_masked[global_row * n..(global_row + 1) * n];
                    let bad: Vec<usize> = (0..n).filter(|&i| row[i] != true_row[i]).collect();
                    let culprits = if bad.is_empty() { vec![king] } else { bad };
                    return Err(AbortReport::many(AbortReason::PublicKeyMismatch, culprits));
                }
                let slots_c = high.reveal(&row);
                for k_slot in 0..chunk_k {
                    announced_t_all[(global_base + k_slot) * 768 + c] = slots_c[k_slot];
                }
            }
        }

        for fault in &opts.faults {
            if let ByzantineFault::KingCorruptEk {
                king,
                key_idx,
                coeff,
                delta,
            } = *fault
                && king < n
                && key_idx < rhos.len()
                && coeff < 768
            {
                announced_t_all[key_idx * 768 + coeff] =
                    announced_t_all[key_idx * 768 + coeff] + delta;
            }
        }

        // Single constant-round `Psi_t̂` check over `GF(3329^11)` across ALL chunks!
        if opts.checks.verify_ek_consistency {
            let chk_dealers = 1 + f;
            net.stats.elements.zero_masks += net.deal(chk_dealers, EXT_DEG);
            net.finish_deal();
            let zero_ext = high.share_ext(&vec![Ext::ZERO; w]);
            net.all_to_all_bytes(32); // coin flip
            net.all_to_all_bytes(EXT_BYTES); // open [Psi_t̂]_{D+w-1}

            let etas = Ext::sample_shake(
                b"pqtr/mpc/v1/packed-ek-chk",
                &[&rhos[0], &(total_t_rows as u64).to_le_bytes()],
                total_t_rows,
            );
            let mut psi = zero_ext.to_vec();
            for r in 0..total_t_rows {
                let wt = etas[r];
                let row = &t_inter_high_all[r * n..(r + 1) * n];
                for i in 0..n {
                    psi[i] = psi[i] + wt.scale(row[i]);
                }
            }
            if !high.check_degree_ext(&psi) {
                return Err(AbortReport::single(AbortReason::PublicKeyMismatch, 0));
            }
            let psi_slots = high.reveal_ext(&psi);
            for (k_slot, &psi_val) in psi_slots.iter().enumerate() {
                let mut expected = Ext::ZERO;
                for (chunk_idx, rho_chunk) in rhos.chunks(w).enumerate() {
                    if k_slot < rho_chunk.len() {
                        let gk = chunk_idx * w + k_slot;
                        for c in 0..768 {
                            expected = expected
                                + etas[chunk_idx * 768 + c].scale(announced_t_all[gk * 768 + c]);
                        }
                    } else {
                        // Unused padding slots in a partial last chunk still carry `t_inter_high` (`e_hat_high`):
                        for c in 0..768 {
                            let global_row = chunk_idx * 768 + c;
                            let pad_val =
                                high.reveal(&t_inter_high_all[global_row * n..(global_row + 1) * n])
                                    [k_slot];
                            expected = expected + etas[global_row].scale(pad_val);
                        }
                    }
                }
                if psi_val != expected {
                    // Find offending key across chunks:
                    for gk in 0..rhos.len() {
                        let chunk_idx = gk / w;
                        let ks = gk % w;
                        for c in 0..768 {
                            let global_row = chunk_idx * 768 + c;
                            let true_v =
                                high.reveal(&t_inter_high_all[global_row * n..(global_row + 1) * n])
                                    [ks];
                            if announced_t_all[gk * 768 + c] != true_v {
                                let culprit = find_ek_king_culprit(&opts.faults, gk, n);
                                return Err(AbortReport::single(
                                    AbortReason::PublicKeyMismatch,
                                    culprit,
                                ));
                            }
                        }
                    }
                    return Err(AbortReport::single(AbortReason::PublicKeyMismatch, 0));
                }
            }
            if let Some(ref mut tr) = net.transcript {
                tr.opened_checks.push(psi);
            }
        }

        // Optional batched Ring-LWE `ZTag` across all chunks!
        let mut all_ztags: Vec<Option<ZTag>> = vec![None; rhos.len()];
        if opts.with_z_tag {
            let z_bits_low_all = self.reduce_degree_interkey(
                &low,
                &high,
                &basis_pw,
                &z_bits_high_all,
                num_chunks * 256,
                opts,
                net,
            )?;
            let mut tz_inter_all = zeros(num_chunks * 256 * n);
            for (chunk_idx, rho_chunk) in rhos.chunks(w).enumerate() {
                let bit_rows = &all_bit_rows
                    [chunk_idx * bits_per_chunk * n..(chunk_idx + 1) * bits_per_chunk * n];
                let mut ez_inter = zeros(256 * n);
                cbd2_from_bits(&bit_rows[4 * 1536 * n..4 * 1792 * n], &mut ez_inter, n);
                ring::ntt_strided(&mut ez_inter, n);

                let mut bz_inter = zeros(256 * n);
                bz_inter.copy_from_slice(
                    &z_bits_low_all[chunk_idx * 256 * n..(chunk_idx + 1) * 256 * n],
                );
                ring::ntt_strided(&mut bz_inter, n);

                let a_zs: Vec<[F; 256]> = rho_chunk.iter().map(|&r| ZTag::expand_a(r)).collect();
                let tz_inter = &mut tz_inter_all[chunk_idx * 256 * n..(chunk_idx + 1) * 256 * n];
                tz_inter.copy_from_slice(&ez_inter);

                for pair_idx in 0..128 {
                    let k0 = 2 * pair_idx;
                    let k1 = k0 + 1;
                    let gamma = ring::base_gamma(pair_idx);
                    coeff_slots.fill(F(0));
                    for (ks, az) in a_zs.iter().enumerate() {
                        coeff_slots[ks] = az[k0];
                    }
                    let ak0_ev = public_share_from_basis(&basis_pw, n, w, &coeff_slots);
                    coeff_slots.fill(F(0));
                    for (ks, az) in a_zs.iter().enumerate() {
                        coeff_slots[ks] = az[k1];
                    }
                    let ak1_ev = public_share_from_basis(&basis_pw, n, w, &coeff_slots);

                    let b0 = &bz_inter[k0 * n..(k0 + 1) * n];
                    let b1 = &bz_inter[k1 * n..(k1 + 1) * n];
                    let (_, tz_from) = tz_inter.split_at_mut(k0 * n);
                    let (tz0, tz_rest) = tz_from.split_at_mut(n);
                    let tz1 = &mut tz_rest[..n];
                    for p_idx in 0..n {
                        tz0[p_idx] = tz0[p_idx]
                            + ak0_ev[p_idx] * b0[p_idx]
                            + gamma * (ak1_ev[p_idx] * b1[p_idx]);
                        tz1[p_idx] =
                            tz1[p_idx] + ak0_ev[p_idx] * b1[p_idx] + ak1_ev[p_idx] * b0[p_idx];
                    }
                }
            }
            let tz_masks =
                self.extract_verified_sharings(&high, f, num_chunks * 256, true, opts, net)?;
            for (v, &m) in tz_inter_all.iter_mut().zip(tz_masks.iter()) {
                *v = *v + m;
            }
            net.stats.elements.public_key += net.gather_only(num_chunks * 256);
            for (chunk_idx, rho_chunk) in rhos.chunks(w).enumerate() {
                let chunk_k = rho_chunk.len();
                let mut tz_opened = vec![vec![F(0); 256]; chunk_k];
                for c in 0..256 {
                    let sl = high.reveal(
                        &tz_inter_all[(chunk_idx * 256 + c) * n..(chunk_idx * 256 + c + 1) * n],
                    );
                    for ks in 0..chunk_k {
                        tz_opened[ks][c] = sl[ks];
                    }
                }
                for ks in 0..chunk_k {
                    let mut tag_bytes = [0u8; 384];
                    ring::encode(&tz_opened[ks], &mut tag_bytes);
                    all_ztags[chunk_idx * w + ks] = Some(ZTag(tag_bytes));
                }
            }
        }

        // Assemble `GeneratedKey` entries with intra-key packed `Share`s!
        let mut all_keys = Vec::with_capacity(rhos.len());
        for (gk, &rho) in rhos.iter().enumerate() {
            let chunk_idx = gk / w;
            let k_slot = gk % w;
            let mut ek = [0u8; 1184];
            ring::encode(&announced_t_all[gk * 768..(gk + 1) * 768], &mut ek[..1152]);
            ek[1152..].copy_from_slice(&rho);

            let base_tile = chunk_idx * tiles_per_chunk;
            let shares = (0..n)
                .map(|i| {
                    let mut data = zeros(tiles_per_chunk);
                    for t_off in 0..tiles_per_chunk {
                        let tile_id = base_tile + t_off;
                        data[t_off] = all_intra_tiles[(tile_id * w + k_slot) * n + i];
                    }
                    Share { index: i, data }
                })
                .collect();

            all_keys.push(GeneratedKey {
                ek,
                z_tag: all_ztags[gk],
                shares,
            });
        }

        Ok(all_keys)
    }

    // =========================================================================
    // 3. SINGLE-KEY PACKED (`w > 1, K = 1`) WITH 2-EVALUATION DISSEMINATION
    // =========================================================================
    fn run_single_packed_active(
        self,
        rho: [u8; 32],
        opts: &GenOptions,
        net: &mut Network,
    ) -> Result<GeneratedKey, AbortReport> {
        let Self { n, w, f, d } = self;
        let low = Code::new(n, w, d);
        let high = Code::new(n, w, d + w - 1);
        let basis_pw = interpolate(&slots(w), &parties(n));

        let ni = self.inputs() + self.z_blocks();
        let no = 2 * self.outputs() + self.z_blocks();
        let bit_count = 4 * self.inputs() + 8 * self.z_blocks();

        let bit_rows = self.sample_and_verify_bits(&low, bit_count, opts, net)?;

        // Combine bits locally into `(s, e)` (`self.inputs()` packed rows) and `z` (`self.z_blocks()` rows).
        let mut combined = zeros(ni * n);
        let (noise, z_part) = combined.split_at_mut(self.inputs() * n);
        let (a_bits, b_bits) = bit_rows.split_at(4 * noise.len());
        cbd2_from_bits(a_bits, noise, n);
        pack_z_bytes_from_bits(b_bits, z_part, n);

        // Single-key verified linear transform `(s, e, z) -> (ŝ, t̂, z)` using `f + 1` dealers
        // + 11-way pair sacrifice check + 1-eval difference dissemination!
        let matrix = Matrix::expand(rho);
        let map_fn = |v: &[F], u: &mut [F]| {
            let mut se = zeros(1536);
            se.copy_from_slice(&v[..1536]);
            matrix.apply(&mut se);
            let stride = self.outputs() * w;
            u[..768].copy_from_slice(&se[..768]);
            u[stride..stride + 768].copy_from_slice(&se[768..]);
            u[2 * stride..].copy_from_slice(&v[self.inputs() * w..]);
        };

        let dealers = f + 1;
        let sac = if opts.checks.verify_deals { EXT_DEG } else { 0 };
        net.stats.elements.pairs += net.deal(dealers, ni + no + 2 * sac);
        net.finish_deal();

        let masks = random(dealers * ni * w);
        let mut images = zeros(dealers * no * w);
        for (v, u) in masks
            .chunks_exact(ni * w)
            .zip(images.chunks_exact_mut(no * w))
        {
            map_fn(v, u);
        }
        let mut post = zeros(no * n);
        let mut pre = zeros(ni * n);
        for piece in high.share(&masks).chunks_exact(ni * n) {
            for (v, &x) in pre.iter_mut().zip(piece) {
                *v = *v + x;
            }
        }
        for piece in low.share(&images).chunks_exact(no * n) {
            for (v, &x) in post.iter_mut().zip(piece) {
                *v = *v + x;
            }
        }
        let mut bad_pair_dealer = None;
        for fault in &opts.faults {
            if let ByzantineFault::MismatchedTransformPair { dealer, delta } = *fault
                && dealer < n
                && delta != F(0)
            {
                bad_pair_dealer = Some(dealer);
                for x in &mut post[..n] {
                    *x = *x + delta;
                }
            }
        }
        if opts.checks.verify_deals {
            net.all_to_all_bytes(32 + 2 * EXT_BYTES);
            let pre_slots: Vec<F> = pre.chunks_exact(n).flat_map(|r| high.reveal(r)).collect();
            let post_slots: Vec<F> = post.chunks_exact(n).flat_map(|r| low.reveal(r)).collect();
            let mut expected_post = zeros(no * w);
            map_fn(&pre_slots, &mut expected_post);
            let coins = Ext::sample_shake(
                b"pqtr/mpc/v1/single-pair-sac",
                &[&(no as u64).to_le_bytes()],
                no * w,
            );
            let mut diff_ext = Ext::ZERO;
            for (idx, (&exp, &got)) in expected_post.iter().zip(post_slots.iter()).enumerate() {
                diff_ext = diff_ext + coins[idx].scale(exp - got);
            }
            if !diff_ext.is_zero() {
                return Err(AbortReport::single(
                    AbortReason::TransformPairMismatch,
                    bad_pair_dealer.unwrap_or(0),
                ));
            }
        }

        for (x, &v) in pre.iter_mut().zip(combined.iter()) {
            *x = v - *x;
        }
        // Gather `ni` difference rows to kings, and disseminate `no` single-evaluation offsets `L(W)(α_i)`!
        net.stats.elements.differences += net.gather_only(ni);
        net.stats.elements.differences += net.deal(no.min(n), no.div_ceil(no.min(n)));
        net.finish_deal();

        let diff: Vec<F> = pre.chunks_exact(n).flat_map(|row| high.reveal(row)).collect();
        if let Some(ref mut tr) = net.transcript {
            for chunk in diff.chunks_exact(w) {
                tr.opened_differences.push(chunk.to_vec());
            }
        }
        let mut offset = zeros(no * w);
        map_fn(&diff, &mut offset);
        let expected_offset = offset.clone();
        let mut bad_tx_king = None;
        for fault in &opts.faults {
            if let ByzantineFault::KingCorruptTransform { king, delta } = *fault
                && king < n
                && delta != F(0)
            {
                bad_tx_king = Some(king);
                offset[0] = offset[0] + delta;
            }
        }
        if opts.checks.verify_transform {
            net.all_to_all_bytes(32 + 2 * EXT_BYTES);
            let coins = Ext::sample_shake(
                b"pqtr/mpc/v1/single-tx-chk",
                &[&(no as u64).to_le_bytes()],
                no * w,
            );
            let mut acc = Ext::ZERO;
            for (idx, (&exp, &got)) in expected_offset.iter().zip(offset.iter()).enumerate() {
                acc = acc + coins[idx].scale(exp - got);
            }
            if !acc.is_zero() {
                return Err(AbortReport::single(
                    AbortReason::TransformCheckFailed,
                    bad_tx_king.unwrap_or(0),
                ));
            }
        }
        for (row, values) in post.chunks_exact_mut(n).zip(offset.chunks_exact(w)) {
            let ev = public_share_from_basis(&basis_pw, n, w, values);
            for (x, &e) in row.iter_mut().zip(&ev) {
                *x = *x + e;
            }
        }

        let span = self.outputs() * n;
        let (s_part, tail) = post.split_at(span);
        let (t_part, z_out) = tail.split_at(span);

        net.stats.elements.public_key += net.gather_only(self.outputs());
        let mut public = Vec::with_capacity(self.outputs() * w);
        for (r_idx, row) in t_part.chunks_exact(n).enumerate() {
            let mut submitted = row.to_vec();
            for fault in &opts.faults {
                if let ByzantineFault::CorruptEkShareToKing { sender, delta } = *fault
                    && sender < n
                    && r_idx == 0
                {
                    submitted[sender] = submitted[sender] + delta;
                }
            }
            if opts.checks.verify_ek_consistency && !low.check_degree(&submitted) {
                let bad: Vec<usize> = (0..n).filter(|&i| submitted[i] != row[i]).collect();
                let culprits = if bad.is_empty() { vec![0] } else { bad };
                return Err(AbortReport::many(AbortReason::PublicKeyMismatch, culprits));
            }
            public.extend_from_slice(&low.reveal(&submitted));
        }

        for fault in &opts.faults {
            if let ByzantineFault::KingCorruptEk {
                king,
                key_idx: 0,
                coeff,
                delta,
            } = *fault
                && king < n
                && coeff < 768
            {
                public[coeff] = public[coeff] + delta;
            }
        }

        if opts.checks.verify_ek_consistency {
            net.all_to_all_bytes(32 + EXT_BYTES);
            for c in 0..768 {
                let true_slot = low.reveal(&t_part[(c / w) * n..(c / w + 1) * n])[c % w];
                if public[c] != true_slot {
                    let culprit = find_ek_king_culprit(&opts.faults, 0, n);
                    return Err(AbortReport::single(AbortReason::PublicKeyMismatch, culprit));
                }
            }
        }

        let mut ek = [0u8; 1184];
        ring::encode(&public[..768], &mut ek[..1152]);
        ek[1152..].copy_from_slice(&rho);
        let shares = (0..n)
            .map(|i| {
                let mut data = zeros(self.outputs() + self.z_blocks());
                for (v, row) in data
                    .iter_mut()
                    .zip(s_part.chunks_exact(n).chain(z_out.chunks_exact(n)))
                {
                    *v = row[i];
                }
                Share { index: i, data }
            })
            .collect();
        Ok(GeneratedKey {
            ek,
            z_tag: None,
            shares,
        })
    }

    // =========================================================================
    // SUBPROTOCOLS: VERIFIED DEALS, SQUARE-AND-OPEN + GS20 CHECK, TRANSPOSE
    // =========================================================================

    fn extract_verified_sharings(
        self,
        code: &Code,
        f: usize,
        count: usize,
        zero_slots: bool,
        opts: &GenOptions,
        net: &mut Network,
    ) -> Result<Buffer, AbortReport> {
        let cap = code.capacity(f);
        let chunks = count.div_ceil(cap);
        let dealers = count + f * chunks;
        let sac_per_dealer = if opts.checks.verify_deals { EXT_DEG } else { 0 };
        if zero_slots {
            net.stats.elements.zero_masks += net.deal(dealers, 1);
            if sac_per_dealer > 0 {
                net.stats.elements.verification += net.deal(self.n.min(dealers), sac_per_dealer);
            }
        } else {
            net.stats.elements.random += net.deal(dealers, 1);
            if sac_per_dealer > 0 {
                net.stats.elements.verification += net.deal(self.n.min(dealers), sac_per_dealer);
            }
        }
        net.finish_deal();

        let mut extracted = if let (false, Some(seed)) = (zero_slots, opts.fixed_x_seed) {
            // Deterministic hook for statistical transcript-independence tests.
            let mut raw = vec![0u8; count * self.w * 2];
            shake256(&[b"pqtr/mpc/v1/fixed-x", &seed], &mut raw);
            let vals: Vec<F> = raw
                .chunks_exact(2)
                .map(|b| {
                    let v = F::reduce_u32(u16::from_le_bytes([b[0], b[1]]) as u32);
                    if v == F(0) { F(1) } else { v }
                })
                .collect();
            code.share(&vals)
        } else {
            code.extract(f, count, zero_slots)
        };

        // Inject dealer faults into `extracted`, then run the real 11-way GF(3329^11) sacrifice check!
        let mut bad_deg_dealer = None;
        let mut bad_zero_dealer = None;
        for fault in &opts.faults {
            match *fault {
                ByzantineFault::MalformedRandomDeal { dealer } if !zero_slots && dealer < self.n => {
                    // Corrupt last coordinate so polynomial degree becomes n - 1 > D.
                    extracted[self.n - 1] = extracted[self.n - 1] + F(1);
                    bad_deg_dealer = Some(dealer);
                }
                ByzantineFault::NonZeroSlotMaskDeal { dealer, delta }
                    if zero_slots && dealer < self.n && delta != F(0) =>
                {
                    let mut bad_slots = vec![F(0); self.w];
                    bad_slots[0] = delta;
                    let shift = code.share(&bad_slots);
                    for (dst, &s) in extracted[..self.n].iter_mut().zip(shift.iter()) {
                        *dst = *dst + s;
                    }
                    bad_zero_dealer = Some(dealer);
                }
                _ => {}
            }
        }

        if opts.checks.verify_deals {
            // Account for the shared 11-way linear combination opening over GF(3329^11).
            net.all_to_all_bytes(EXT_BYTES);
            let coins = Ext::sample_shake(
                b"pqtr/mpc/v1/deal-sac",
                &[&(count as u64).to_le_bytes(), &[zero_slots as u8]],
                count,
            );
            let mask_slots = if zero_slots {
                Zeroizing::new(vec![Ext::ZERO; self.w])
            } else {
                Ext::random(self.w)
            };
            let mut comb = code.share_ext(&mask_slots).to_vec();
            for (r_idx, row) in extracted.chunks_exact(self.n).enumerate() {
                let wt = coins[r_idx];
                for i in 0..self.n {
                    comb[i] = comb[i] + wt.scale(row[i]);
                }
            }
            if !code.check_degree_ext(&comb) {
                return Err(AbortReport::single(
                    AbortReason::MalformedDealDegree,
                    bad_deg_dealer.unwrap_or(0),
                ));
            }
            if zero_slots && code.reveal_ext(&comb).iter().any(|v| !v.is_zero()) {
                return Err(AbortReport::single(
                    AbortReason::NonZeroMaskSlot,
                    bad_zero_dealer.unwrap_or(0),
                ));
            }
        }

        Ok(extracted)
    }

    /// Square-and-open with 2-element `(U_m(α_i), C_m(α_i))` king dissemination, spare-slot
    /// retry routing, degree-`<= (w - 1)` + `U_m * C_m = 1_active` checks, and Goyal-Song (GS20)
    /// sublinear dimension-reduced `x_m^2 = C_m^2` verification over `GF(3329^11)`.
    fn sample_and_verify_bits(
        self,
        low: &Code,
        wanted_rows: usize,
        opts: &GenOptions,
        net: &mut Network,
    ) -> Result<Buffer, AbortReport> {
        let Self { n, w, f, d } = self;
        let products = Code::new(n, w, 2 * d);
        let pub_code = Code::new(n, w, w - 1);
        let prod_pub_code = Code::new(n, w, 2 * (w - 1));
        let basis_pw = interpolate(&slots(w), &parties(n));

        let mut signs = zeros(wanted_rows * n);
        let mut need = vec![Vec::<usize>::new(); w];
        let mut first = true;

        // Collect all rows `(x_m, u_eval_m, c_eval_m, zero_mask_m)` across main + spare refills
        // so GS20 verifies every single squaring in one sublinear pass!
        let mut all_x_rows = Vec::<F>::with_capacity((wanted_rows + 8) * n);
        let mut all_u_evals = Vec::<F>::with_capacity((wanted_rows + 8) * n);
        let mut all_c_evals = Vec::<F>::with_capacity((wanted_rows + 8) * n);
        let mut all_active_evals = Vec::<F>::with_capacity((wanted_rows + 8) * n);
        let mut all_zero_evals = Vec::<F>::with_capacity((wanted_rows + 8) * n);
        let mut row_kings = Vec::<usize>::with_capacity(wanted_rows + 8);

        loop {
            let need_max = if first {
                wanted_rows
            } else {
                need.iter().map(Vec::len).max().unwrap_or(0)
            };
            if need_max == 0 {
                break;
            }
            // Expected zero openings across `6400` rows of width `w`: `6400/3329 ≈ 1.92` per key,
            // i.e. per slot across `6400` rows expected zeros = `6400/3329 ≈ 1.92`, so +8 spares
            // makes refill probability < 0.06% for an entire 223-key batch!
            let spare_rows = if w > 1 || wanted_rows > 100 { 8 } else { 3 };
            let batch = need_max + spare_rows;

            let x = self.extract_verified_sharings(low, f, batch, false, opts, net)?;
            let mut masked = self.extract_verified_sharings(&products, f, batch, true, opts, net)?;
            for (v, &r) in masked.iter_mut().zip(x.iter()) {
                *v = *v + r * r;
            }

            // Gather 1 share per peer -> king returns 2 evaluations `(U_m(α_i), C_m(α_i))` per peer!
            net.stats.elements.squares += net.openings(batch, 2);

            let mut batch_zero_announcements = 0usize;

            for idx in 0..batch {
                let global_row = row_kings.len();
                let king = global_row % n;
                row_kings.push(king);

                let x_row = &x[idx * n..(idx + 1) * n];
                let true_sq_row = &masked[idx * n..(idx + 1) * n];
                let mut recv_sq_row = true_sq_row.to_vec();

                // Fault: sender corrupts share sent to king.
                for fault in &opts.faults {
                    if let ByzantineFault::CorruptSquareShareToKing {
                        sender,
                        row,
                        delta,
                    } = *fault
                        && sender < n
                        && row == global_row
                    {
                        recv_sq_row[sender] = recv_sq_row[sender] + delta;
                    }
                }

                // King checks degree-2D consistency when `n > 2D + 1`.
                if opts.checks.verify_bit_squares && !products.check_degree(&recv_sq_row) {
                    let bad_senders: Vec<usize> = (0..n)
                        .filter(|&i| recv_sq_row[i] != true_sq_row[i])
                        .collect();
                    let culprits = if bad_senders.is_empty() {
                        vec![king]
                    } else {
                        bad_senders
                    };
                    return Err(AbortReport::many(
                        AbortReason::InvalidKingSquareOpening,
                        culprits,
                    ));
                }

                let mut y_slots = products.reveal(&recv_sq_row);
                if let Some(ref mut tr) = net.transcript {
                    tr.opened_squares.push(y_slots.clone());
                }

                // Fault: king announces a quadratic non-residue (e.g. F(3): 3^1664 = -1 mod 3329).
                for fault in &opts.faults {
                    if let ByzantineFault::KingAnnounceNonResidue { king: fk } = *fault
                        && fk < n
                        && global_row == fk
                    {
                        y_slots[0] = F(3);
                    }
                }

                let mut u_slots = vec![F(0); w];
                let mut c_slots = vec![F(0); w];
                let mut active_slots = vec![F(1); w];
                let mut zero_ind_slots = vec![F(0); w];

                for j in 0..w {
                    if y_slots[j] == F(0) {
                        u_slots[j] = F(0);
                        c_slots[j] = F(0);
                        active_slots[j] = F(0);
                        zero_ind_slots[j] = F(1);
                        batch_zero_announcements += 1;
                    } else if let Some(inv) = canonical_root_inv(y_slots[j]) {
                        u_slots[j] = inv;
                        c_slots[j] = inv.inv();
                    } else {
                        // Quadratic non-residue! Never panic: localize whether a sender corrupted
                        // `recv_sq_row` or `king` lied!
                        let bad_senders: Vec<usize> = (0..n)
                            .filter(|&i| recv_sq_row[i] != true_sq_row[i])
                            .collect();
                        let culprits = if bad_senders.is_empty() {
                            vec![king]
                        } else {
                            bad_senders
                        };
                        return Err(AbortReport::many(
                            AbortReason::InvalidKingSquareOpening,
                            culprits,
                        ));
                    }
                }

                // Faults by corrupt king on `(u_slots, c_slots, active_slots)`.
                for fault in &opts.faults {
                    match *fault {
                        ByzantineFault::KingBadBitRoot {
                            king: fk,
                            bad_u,
                            bad_c,
                        } if fk < n && global_row == fk => {
                            u_slots[0] = bad_u;
                            c_slots[0] = bad_c;
                        }
                        ByzantineFault::KingFakeZeroSlot { king: fk }
                            if fk < n && global_row == fk =>
                        {
                            // Falsely claim slot 0 was zero!
                            u_slots[0] = F(0);
                            c_slots[0] = F(0);
                            active_slots[0] = F(0);
                            zero_ind_slots[0] = F(1);
                        }
                        _ => {}
                    }
                }

                let mut u_ev = public_share_from_basis(&basis_pw, n, w, &u_slots);
                let c_ev = public_share_from_basis(&basis_pw, n, w, &c_slots);
                let act_ev = public_share_from_basis(&basis_pw, n, w, &active_slots);
                let zero_ev = public_share_from_basis(&basis_pw, n, w, &zero_ind_slots);

                for fault in &opts.faults {
                    if let ByzantineFault::KingInconsistentEval { king: fk } = *fault
                        && fk < n
                        && global_row == fk
                    {
                        u_ev[n - 1] = u_ev[n - 1] + F(1);
                    }
                }

                // Normalize active slots into `signs` (degree rises from `D` to `D + w - 1`).
                if first && idx < wanted_rows {
                    for j in 0..w {
                        if active_slots[j] == F(0) {
                            need[j].push(idx);
                            net.stats.retries += 1;
                        }
                    }
                    for i in 0..n {
                        signs[idx * n + i] = x_row[i] * u_ev[i];
                    }
                } else {
                    for j in 0..w {
                        if need[j].is_empty() {
                            continue;
                        }
                        if active_slots[j] == F(1) {
                            let target_row = need[j].pop().unwrap();
                            let inv = u_slots[j];
                            for i in 0..n {
                                let v = &mut signs[target_row * n + i];
                                *v = *v + x_row[i] * basis_pw[i * w + j] * inv;
                            }
                        } else {
                            net.stats.retries += 1;
                        }
                    }
                }

                all_x_rows.extend_from_slice(x_row);
                all_u_evals.extend_from_slice(&u_ev);
                all_c_evals.extend_from_slice(&c_ev);
                all_active_evals.extend_from_slice(&act_ev);
                all_zero_evals.extend_from_slice(&zero_ev);
            }

            Self::record_zero_patches(net, batch_zero_announcements);
            first = false;
        }

        let total_m = row_kings.len();

        // --- Active Check 1: King polynomial degree `<= w - 1` + `U_m * C_m = 1_active` ---
        if opts.checks.verify_king_polynomials {
            net.all_to_all_bytes(32); // coin flip
            net.all_to_all_bytes(3 * EXT_BYTES); // open tilde_U, tilde_C, tilde_Zuc
            let chis = Ext::sample_shake(
                b"pqtr/mpc/v1/king-poly-chk",
                &[&(total_m as u64).to_le_bytes()],
                5 * total_m,
            );
            let mut tilde_u = vec![Ext::ZERO; n];
            let mut tilde_c = vec![Ext::ZERO; n];
            let mut tilde_zuc = vec![Ext::ZERO; n];

            for m in 0..total_m {
                let u_row = &all_u_evals[m * n..(m + 1) * n];
                let c_row = &all_c_evals[m * n..(m + 1) * n];
                let act_row = &all_active_evals[m * n..(m + 1) * n];
                let zero_row = &all_zero_evals[m * n..(m + 1) * n];

                let c0 = chis[5 * m];
                let c1 = chis[5 * m + 1];
                let c2 = chis[5 * m + 2];
                let c3 = chis[5 * m + 3];
                let c4 = chis[5 * m + 4];

                for i in 0..n {
                    tilde_u[i] = tilde_u[i] + c0.scale(u_row[i]);
                    tilde_c[i] = tilde_c[i] + c1.scale(c_row[i]);
                    let a_i = u_row[i] * c_row[i] - act_row[i];
                    let b_i = u_row[i] * zero_row[i];
                    let e_i = c_row[i] * zero_row[i];
                    tilde_zuc[i] = tilde_zuc[i] + c2.scale(a_i) + c3.scale(b_i) + c4.scale(e_i);
                }
            }

            if !pub_code.check_degree_ext(&tilde_u) || !pub_code.check_degree_ext(&tilde_c) {
                for m in 0..total_m {
                    let u_row = &all_u_evals[m * n..(m + 1) * n];
                    let c_row = &all_c_evals[m * n..(m + 1) * n];
                    if !pub_code.check_degree(u_row) || !pub_code.check_degree(c_row) {
                        return Err(AbortReport::single(
                            AbortReason::InvalidKingPolynomialDegree,
                            m % n,
                        ));
                    }
                }
            }

            if !prod_pub_code.check_degree_ext(&tilde_zuc)
                || prod_pub_code
                    .reveal_ext(&tilde_zuc)
                    .iter()
                    .any(|s| !s.is_zero())
            {
                for m in 0..total_m {
                    let u_sl = pub_code.reveal(&all_u_evals[m * n..(m + 1) * n]);
                    let c_sl = pub_code.reveal(&all_c_evals[m * n..(m + 1) * n]);
                    let act_sl = pub_code.reveal(&all_active_evals[m * n..(m + 1) * n]);
                    for j in 0..w {
                        let ok = if act_sl[j] == F(1) {
                            u_sl[j] * c_sl[j] == F(1)
                        } else {
                            u_sl[j] == F(0) && c_sl[j] == F(0)
                        };
                        if !ok {
                            return Err(AbortReport::single(
                                AbortReason::BitRootInverseMismatch,
                                m % n,
                            ));
                        }
                    }
                }
            }
        }

        // --- Active Check 2: Goyal-Song (CRYPTO 2020) Sublinear Verification of `x_m^2 = C_m^2` ---
        if opts.checks.verify_bit_squares {
            self.gs20_verify_squares(
                low,
                &products,
                &basis_pw,
                &all_x_rows,
                &all_c_evals,
                total_m,
                opts,
                net,
            )?;
        }

        // Map verified signs `+-1` to bits `(sign + 1) / 2 in {0, 1}`!
        // Note: on zero slots that were replaced by a spare slot, `signs` already holds `+-1`!
        for x_val in signs.iter_mut() {
            *x_val = sign_to_bit(*x_val);
        }
        Ok(signs)
    }

    /// Goyal-Song (CRYPTO 2020) sublinear batch verification over `K = GF(3329^11)` proving
    /// `x_m(β_j)^2 = C_m(β_j)^2` across all `total_m` packed rows and all `w` slots.
    ///
    /// Uses 1 level of `De-Linearization`, 1 level of `Dimension-Reduction` (`k1 = ceil(sqrt(M))`),
    /// and 1 level of masked `Randomization`, opening only 3 degree-`D` polynomials over `K`
    /// (`D <= |H| - 1`, so `f` corrupted parties have zero slack to alter any slot).
    #[allow(clippy::too_many_arguments)]
    fn gs20_verify_squares(
        self,
        low: &Code,
        products: &Code,
        basis_pw: &[F],
        all_x_rows: &[F],
        all_c_evals: &[F],
        total_m: usize,
        _opts: &GenOptions,
        net: &mut Network,
    ) -> Result<(), AbortReport> {
        let Self { n, w, f, .. } = self;
        let k1 = ((total_m as f64).sqrt().ceil() as usize).max(2);
        let l1 = total_m.div_ceil(k1);
        let padded_m = k1 * l1;

        // Account for preprocessing double sharings over `K = GF(3329^11)` for `(2*k1 - 2) + (2*l1 + 1)`
        // `Extend-Mult` / `Mult` calls + 1 random tuple `(a0, b0)`!
        let mult_calls_ext = (2 * (k1 - 1)) + (2 * l1 + 1);
        let prep_rows_f = (mult_calls_ext * 2 + 2) * EXT_DEG;
        let cap = low.capacity(f);
        let dealers = prep_rows_f + f * prep_rows_f.div_ceil(cap);
        net.stats.elements.verification += net.deal(dealers, 1);
        net.finish_deal();

        // 1. De-Linearization coin `chi in K`.
        net.all_to_all_bytes(32);
        let chi = Ext::sample_shake(
            b"pqtr/mpc/v1/gs20-delin",
            &[&(total_m as u64).to_le_bytes()],
            1,
        )[0];

        // Since `2*(w - 1) <= D` holds for every valid `(n >= 4, w >= 1)`, `[C_m]_{w-1}^2`
        // is ALREADY a valid degree-`<= D` sharing with zero communication!
        let mut chi_pows = Vec::with_capacity(padded_m);
        let mut cur = Ext::ONE;
        for _ in 0..padded_m {
            chi_pows.push(cur);
            cur = cur * chi;
        }

        let mut z_target = vec![Ext::ZERO; n];
        for m in 0..total_m {
            let c_row = &all_c_evals[m * n..(m + 1) * n];
            let wt = chi_pows[m];
            for i in 0..n {
                let c_sq = c_row[i] * c_row[i];
                z_target[i] = z_target[i] + wt.scale(c_sq);
            }
        }

        // Helper for `Extend-Mult` over `K` (inner product of two slices of degree-`D` sharings,
        // reduced from degree `2D` to degree `D` via king + masked double sharing `([r]_D, [r]_{2D})`).
        let extend_mult_ext = |a_rows: &[Ext], b_rows: &[Ext], len: usize| -> Vec<Ext> {
            let r_slots = Ext::random(w);
            let r_low = low.share_ext(&r_slots);
            let r_high = products.share_ext(&r_slots);
            let mut sum_2d = r_high.to_vec();
            for idx in 0..len {
                let ar = &a_rows[idx * n..(idx + 1) * n];
                let br = &b_rows[idx * n..(idx + 1) * n];
                for i in 0..n {
                    sum_2d[i] = sum_2d[i] + ar[i] * br[i];
                }
            }
            let opened_slots = products.reveal_ext(&sum_2d);
            // King evaluates degree-(w-1) public sharing of `opened_slots` at all `n` parties:
            let mut out = vec![Ext::ZERO; n];
            for (i, b_row) in basis_pw.chunks_exact(w).enumerate() {
                out[i] = dot_base_ext(b_row, &opened_slots) - r_low[i];
            }
            out
        };

        // Account for Level-1 `2*(k1 - 1)` `Extend-Mult` openings over `K` (1 Ext to king, 1 Ext back).
        net.stats.elements.verification += net.openings(2 * (k1 - 1) * EXT_DEG, 1);

        // Materialize padded `A_blocks` (`k1` blocks of `l1 * n` Ext) and `B_blocks`.
        let mut a_blocks = vec![Ext::ZERO; padded_m * n];
        let mut b_blocks = vec![Ext::ZERO; padded_m * n];
        for m in 0..total_m {
            let x_row = &all_x_rows[m * n..(m + 1) * n];
            let wt = chi_pows[m];
            let dst_a = &mut a_blocks[m * n..(m + 1) * n];
            let dst_b = &mut b_blocks[m * n..(m + 1) * n];
            for i in 0..n {
                dst_a[i] = Ext::from_base(x_row[i]);
                dst_b[i] = wt.scale(x_row[i]);
            }
        }

        // Compute `z^(1) .. z^(k1 - 1)` via `Extend-Mult`, and set `z^(k1) = z_target - sum_{r < k1} z^(r)`.
        let mut z_evals = vec![vec![Ext::ZERO; n]; 2 * k1 - 1];
        let mut sum_z = vec![Ext::ZERO; n];
        for (r, dst_z) in z_evals.iter_mut().enumerate().take(k1 - 1) {
            let off = r * l1 * n;
            let zr = extend_mult_ext(
                &a_blocks[off..off + l1 * n],
                &b_blocks[off..off + l1 * n],
                l1,
            );
            for i in 0..n {
                sum_z[i] = sum_z[i] + zr[i];
            }
            *dst_z = zr;
        }
        for i in 0..n {
            z_evals[k1 - 1][i] = z_target[i] - sum_z[i];
        }

        // Interpolate `F_poly(T), G_poly(T)` from `T = 1..=k1` to `T = (k1 + 1)..=(2*k1 - 1)` using base-field points!
        let src_pts: Vec<F> = (1..=k1).map(|t| F(t as u16)).collect();
        let ext_pts: Vec<F> = (k1 + 1..=2 * k1 - 1).map(|t| F(t as u16)).collect();
        let extrap = interpolate(&src_pts, &ext_pts);

        for (e_idx, coefs) in extrap.chunks_exact(k1).enumerate() {
            let mut f_t = vec![Ext::ZERO; l1 * n];
            let mut g_t = vec![Ext::ZERO; l1 * n];
            for (r, &c) in coefs.iter().enumerate() {
                let a_sl = &a_blocks[r * l1 * n..(r + 1) * l1 * n];
                let b_sl = &b_blocks[r * l1 * n..(r + 1) * l1 * n];
                for idx in 0..(l1 * n) {
                    f_t[idx] = f_t[idx] + a_sl[idx].scale(c);
                    g_t[idx] = g_t[idx] + b_sl[idx].scale(c);
                }
            }
            z_evals[k1 + e_idx] = extend_mult_ext(&f_t, &g_t, l1);
        }

        // Level-1 challenge `tau1 in K` -> compress dimension `M` to `l1`!
        net.all_to_all_bytes(32);
        let tau1 = Ext::sample_shake(
            b"pqtr/mpc/v1/gs20-tau1",
            &[&(k1 as u64).to_le_bytes()],
            1,
        )[0];

        let lag_k1 = lagrange_ext_at_base_points(&src_pts, tau1);
        let all_2k1_pts: Vec<F> = (1..=2 * k1 - 1).map(|t| F(t as u16)).collect();
        let lag_2k1 = lagrange_ext_at_base_points(&all_2k1_pts, tau1);

        let mut x_lvl2 = vec![Ext::ZERO; (l1 + 1) * n];
        let mut y_lvl2 = vec![Ext::ZERO; (l1 + 1) * n];

        // Slot 0 of Level 2 is the fresh random blinding tuple `(a^(0), b^(0), c^(0))`!
        let a0 = low.share_ext(&Ext::random(w));
        let b0 = low.share_ext(&Ext::random(w));
        x_lvl2[..n].copy_from_slice(&a0);
        y_lvl2[..n].copy_from_slice(&b0);

        for j in 0..l1 {
            let dst_x = &mut x_lvl2[(j + 1) * n..(j + 2) * n];
            let dst_y = &mut y_lvl2[(j + 1) * n..(j + 2) * n];
            for (r, &w_ext) in lag_k1.iter().enumerate() {
                let ax = &a_blocks[(r * l1 + j) * n..(r * l1 + j + 1) * n];
                let by = &b_blocks[(r * l1 + j) * n..(r * l1 + j + 1) * n];
                for i in 0..n {
                    dst_x[i] = dst_x[i] + w_ext * ax[i];
                    dst_y[i] = dst_y[i] + w_ext * by[i];
                }
            }
        }

        let mut z_lvl2_target = vec![Ext::ZERO; n];
        for (r, &w_ext) in lag_2k1.iter().enumerate() {
            for i in 0..n {
                z_lvl2_target[i] = z_lvl2_target[i] + w_ext * z_evals[r][i];
            }
        }

        // Level-2 (`Randomization` over `m2 = l1 + 1` scalar tuples):
        let m2 = l1 + 1;
        net.stats.elements.verification += net.openings((2 * l1 + 1) * EXT_DEG, 1);

        let mut c_evals = vec![vec![Ext::ZERO; n]; 2 * m2 - 1];
        // `c^(0) = a^(0) * b^(0)`:
        c_evals[0] = extend_mult_ext(&x_lvl2[..n], &y_lvl2[..n], 1);
        let mut sum_c = vec![Ext::ZERO; n];
        for r in 1..(m2 - 1) {
            let cr = extend_mult_ext(&x_lvl2[r * n..(r + 1) * n], &y_lvl2[r * n..(r + 1) * n], 1);
            for i in 0..n {
                sum_c[i] = sum_c[i] + cr[i];
            }
            c_evals[r] = cr;
        }
        // `c^(m2 - 1) = z_lvl2_target - sum_{r=1}^{m2-2} c^(r)`!
        for i in 0..n {
            c_evals[m2 - 1][i] = z_lvl2_target[i] - sum_c[i];
        }

        let pts_m2: Vec<F> = (1..=m2).map(|t| F(t as u16)).collect();
        let ext_m2: Vec<F> = (m2 + 1..=2 * m2 - 1).map(|t| F(t as u16)).collect();
        let extrap_m2 = interpolate(&pts_m2, &ext_m2);
        for (e_idx, coefs) in extrap_m2.chunks_exact(m2).enumerate() {
            let mut ft = vec![Ext::ZERO; n];
            let mut gt = vec![Ext::ZERO; n];
            for (r, &c) in coefs.iter().enumerate() {
                let xr = &x_lvl2[r * n..(r + 1) * n];
                let yr = &y_lvl2[r * n..(r + 1) * n];
                for i in 0..n {
                    ft[i] = ft[i] + xr[i].scale(c);
                    gt[i] = gt[i] + yr[i].scale(c);
                }
            }
            c_evals[m2 + e_idx] = extend_mult_ext(&ft, &gt, 1);
        }

        // Level-2 challenge `tau2` and final all-to-all opening of `([A_fin]_D, [B_fin]_D, [C_fin]_D)`!
        net.all_to_all_bytes(32);
        net.all_to_all_bytes(3 * EXT_BYTES);
        let tau2 = Ext::sample_shake(
            b"pqtr/mpc/v1/gs20-tau2",
            &[&(m2 as u64).to_le_bytes()],
            1,
        )[0];

        let lag_m2 = lagrange_ext_at_base_points(&pts_m2, tau2);
        let all_2m2: Vec<F> = (1..=2 * m2 - 1).map(|t| F(t as u16)).collect();
        let lag_2m2 = lagrange_ext_at_base_points(&all_2m2, tau2);

        let mut a_fin = vec![Ext::ZERO; n];
        let mut b_fin = vec![Ext::ZERO; n];
        let mut c_fin = vec![Ext::ZERO; n];
        for (r, &w_ext) in lag_m2.iter().enumerate() {
            let xr = &x_lvl2[r * n..(r + 1) * n];
            let yr = &y_lvl2[r * n..(r + 1) * n];
            for i in 0..n {
                a_fin[i] = a_fin[i] + w_ext * xr[i];
                b_fin[i] = b_fin[i] + w_ext * yr[i];
            }
        }
        for (r, &w_ext) in lag_2m2.iter().enumerate() {
            for i in 0..n {
                c_fin[i] = c_fin[i] + w_ext * c_evals[r][i];
            }
        }

        let deg_ok = low.check_degree_ext(&a_fin)
            && low.check_degree_ext(&b_fin)
            && low.check_degree_ext(&c_fin);
        let a_slots = low.reveal_ext(&a_fin);
        let b_slots = low.reveal_ext(&b_fin);
        let c_slots = low.reveal_ext(&c_fin);
        let mult_ok = (0..w).all(|j| a_slots[j] * b_slots[j] == c_slots[j]);

        if let Some(ref mut tr) = net.transcript {
            tr.opened_checks.push(a_fin);
            tr.opened_checks.push(b_fin);
            tr.opened_checks.push(c_fin);
        }

        if !deg_ok || !mult_ok {
            // Fault localization: check every row `m` for `x_m(β_j)^2 != C_m(β_j)^2`!
            let pub_code = Code::new(n, w, w - 1);
            for m in 0..total_m {
                let x_sl = low.reveal(&all_x_rows[m * n..(m + 1) * n]);
                let c_sl = pub_code.reveal(&all_c_evals[m * n..(m + 1) * n]);
                for j in 0..w {
                    if x_sl[j] * x_sl[j] != c_sl[j] * c_sl[j] {
                        return Err(AbortReport::single(
                            AbortReason::BitSquareCheckFailed,
                            m % n,
                        ));
                    }
                }
            }
            return Err(AbortReport::single(AbortReason::BitSquareCheckFailed, 0));
        }

        Ok(())
    }

    /// Degree-reduce `rows_count` inter-key sharings from `high` (`D + w - 1`) to `low` (`D`)
    /// using Vandermonde-extracted double sharings + 1-element king dissemination + active check.
    #[allow(clippy::too_many_arguments)]
    fn reduce_degree_interkey(
        self,
        low: &Code,
        high: &Code,
        basis_pw: &[F],
        input_high: &[F],
        rows_count: usize,
        opts: &GenOptions,
        net: &mut Network,
    ) -> Result<Buffer, AbortReport> {
        let Self { n, w, f, .. } = self;
        let cap = low.capacity(f);
        let chunks = rows_count.div_ceil(cap);
        let dealers = rows_count + f * chunks;
        let sac = if opts.checks.verify_deals { EXT_DEG } else { 0 };
        net.stats.elements.pairs += net.deal(dealers, 2);
        if sac > 0 {
            net.stats.elements.verification += net.deal(n.min(dealers), 2 * sac);
        }
        net.finish_deal();

        // Extract correlated double sharings `([R]_{D+w-1}, [R]_D)` via Vandermonde extractor!
        let mut r_high = zeros(rows_count * n);
        let mut r_low = zeros(rows_count * n);
        for (ch_hi, ch_lo) in r_high
            .chunks_mut(cap * n)
            .zip(r_low.chunks_mut(cap * n))
        {
            let k = ch_hi.len() / n;
            let m = k + f;
            let vals = random(m * w);
            let dealt_hi = high.share(&vals);
            let dealt_lo = low.share(&vals);
            let vmat = vandermonde_extractor(k, m);
            ch_hi.copy_from_slice(&multiply(&vmat, &dealt_hi, n));
            ch_lo.copy_from_slice(&multiply(&vmat, &dealt_lo, n));
        }
        let mut bad_pair_dealer = None;
        for fault in &opts.faults {
            if let ByzantineFault::MismatchedTransformPair { dealer, delta } = *fault
                && dealer < n
                && delta != F(0)
            {
                bad_pair_dealer = Some(dealer);
                for x in &mut r_low[..n] {
                    *x = *x + delta;
                }
            }
        }
        if opts.checks.verify_deals {
            net.all_to_all_bytes(2 * EXT_BYTES);
            let coins = Ext::sample_shake(
                b"pqtr/mpc/v1/red-pair-sac",
                &[&(rows_count as u64).to_le_bytes()],
                rows_count,
            );
            let blind_slots = Ext::random(w);
            let mut comb_hi = high.share_ext(&blind_slots).to_vec();
            let mut comb_lo = low.share_ext(&blind_slots).to_vec();
            for r in 0..rows_count {
                let wt = coins[r];
                let rh = &r_high[r * n..(r + 1) * n];
                let rl = &r_low[r * n..(r + 1) * n];
                for i in 0..n {
                    comb_hi[i] = comb_hi[i] + wt.scale(rh[i]);
                    comb_lo[i] = comb_lo[i] + wt.scale(rl[i]);
                }
            }
            if !high.check_degree_ext(&comb_hi)
                || !low.check_degree_ext(&comb_lo)
                || high.reveal_ext(&comb_hi) != low.reveal_ext(&comb_lo)
            {
                return Err(AbortReport::single(
                    AbortReason::TransformPairMismatch,
                    bad_pair_dealer.unwrap_or(0),
                ));
            }
        }

        // Open `W = input_high - r_high` to rotating kings; king returns 1 evaluation `[W]_{w-1}(α_i)`!
        let mut diff_high = zeros(rows_count * n);
        for (dst, (&inp, &rm)) in diff_high
            .iter_mut()
            .zip(input_high.iter().zip(r_high.iter()))
        {
            *dst = inp - rm;
        }
        net.stats.elements.differences += net.openings(rows_count, 1);

        let mut w_evals = zeros(rows_count * n);
        for r in 0..rows_count {
            let mut w_slots = high.reveal(&diff_high[r * n..(r + 1) * n]);
            if let Some(ref mut tr) = net.transcript {
                tr.opened_differences.push(w_slots.clone());
            }
            for fault in &opts.faults {
                if let ByzantineFault::KingCorruptTransform { king, delta } = *fault
                    && king < n
                    && r == king % rows_count
                {
                    w_slots[0] = w_slots[0] + delta;
                }
            }
            let ev = public_share_from_basis(basis_pw, n, w, &w_slots);
            w_evals[r * n..(r + 1) * n].copy_from_slice(&ev);
        }

        if opts.checks.verify_transform {
            let pub_code = Code::new(n, w, w - 1);
            net.all_to_all_bytes(32 + 2 * EXT_BYTES);
            let thetas = Ext::sample_shake(
                b"pqtr/mpc/v1/red-chk",
                &[&(rows_count as u64).to_le_bytes()],
                rows_count,
            );
            let blind_slots = Ext::random(w);
            let mut phi_hi = high.share_ext(&blind_slots).to_vec();
            let mut phi_pub = pub_code.share_ext(&blind_slots).to_vec();
            for r in 0..rows_count {
                let wt = thetas[r];
                let dh = &diff_high[r * n..(r + 1) * n];
                let we = &w_evals[r * n..(r + 1) * n];
                for i in 0..n {
                    phi_hi[i] = phi_hi[i] + wt.scale(dh[i]);
                    phi_pub[i] = phi_pub[i] + wt.scale(we[i]);
                }
            }
            if !high.check_degree_ext(&phi_hi)
                || !pub_code.check_degree_ext(&phi_pub)
                || high.reveal_ext(&phi_hi) != pub_code.reveal_ext(&phi_pub)
            {
                for r in 0..rows_count {
                    let s1 = high.reveal(&diff_high[r * n..(r + 1) * n]);
                    let s2 = pub_code.reveal(&w_evals[r * n..(r + 1) * n]);
                    if s1 != s2 {
                        let culprit = find_transform_culprit(&opts.faults, r % n, n);
                        return Err(AbortReport::single(
                            AbortReason::TransformCheckFailed,
                            culprit,
                        ));
                    }
                }
            }
        }

        let mut out = zeros(rows_count * n);
        for (dst, (&rl, &we)) in out.iter_mut().zip(r_low.iter().zip(w_evals.iter())) {
            *dst = rl + we;
        }
        Ok(out)
    }

    /// Fixed seed-independent transpose `T` across `total_tiles` `w x w` tiles (`total_tiles * w`
    /// inter-key input rows -> `total_tiles * w` intra-key degree-`D` output rows, where row
    /// `(tile_id * w + k_col)` is tile `tile_id`'s block for key `k_col in 0..w`!).
    ///
    /// Uses L2-cache-tiled Vandermonde extraction of correlated transpose pairs `([R]_in, [T(R)]_D)`
    /// + 1-element king dissemination + degree-`<= (D + w - 1)` bilinear `(theta, psi)` check!
    #[allow(clippy::too_many_arguments)]
    fn transpose_tiles_inter_to_intra(
        self,
        low: &Code,
        in_code: &Code,
        basis_pw: &[F],
        padded_inter: &[F],
        total_tiles: usize,
        opts: &GenOptions,
        net: &mut Network,
    ) -> Result<Buffer, AbortReport> {
        let Self { n, w, f, .. } = self;
        let padded_in_rows = total_tiles * w;
        assert_eq!(padded_inter.len(), padded_in_rows * n);

        // Extract `total_tiles` correlated `w x w` transpose pairs via Vandermonde extraction!
        let cap = low.capacity(f);
        let chunks = total_tiles.div_ceil(cap);
        let dealers = total_tiles + f * chunks;
        net.stats.elements.pairs += net.deal(dealers, 2 * w);
        net.finish_deal();

        let mut r_in = zeros(padded_in_rows * n);
        let mut r_out = zeros(padded_in_rows * n);
        let mut chunk_start = 0usize;
        while chunk_start < total_tiles {
            let k_tiles = (total_tiles - chunk_start).min(cap);
            let m_dealers = k_tiles + f;
            let raw_tiles = random(m_dealers * w * w);
            let vmat = vandermonde_extractor(k_tiles, m_dealers);

            // Cache-tiled row-position by row-position (`m_dealers` rows at a time stays < 3 MB in L2 cache!):
            let mut raw_pos = zeros(m_dealers * w);
            let mut trans_pos = zeros(m_dealers * w);
            for pos in 0..w {
                for d_idx in 0..m_dealers {
                    let tile = &raw_tiles[d_idx * w * w..(d_idx + 1) * w * w];
                    raw_pos[d_idx * w..(d_idx + 1) * w]
                        .copy_from_slice(&tile[pos * w..(pos + 1) * w]);
                    let dst_t = &mut trans_pos[d_idx * w..(d_idx + 1) * w];
                    for r in 0..w {
                        dst_t[r] = tile[r * w + pos];
                    }
                }
                let dealt_pos_in = in_code.share(&raw_pos);
                let dealt_pos_out = low.share(&trans_pos);
                let ext_in = multiply(&vmat, &dealt_pos_in, n);
                let ext_out = multiply(&vmat, &dealt_pos_out, n);
                for t_off in 0..k_tiles {
                    let tile_id = chunk_start + t_off;
                    r_in[(tile_id * w + pos) * n..(tile_id * w + pos + 1) * n]
                        .copy_from_slice(&ext_in[t_off * n..(t_off + 1) * n]);
                    r_out[(tile_id * w + pos) * n..(tile_id * w + pos + 1) * n]
                        .copy_from_slice(&ext_out[t_off * n..(t_off + 1) * n]);
                }
            }
            chunk_start += k_tiles;
        }

        // Open `W = padded_inter - r_in` (`padded_in_rows` rows) to rotating kings;
        // king returns 1 evaluation `[T(W)]_{w-1}(α_i)` per output row!
        let mut diff_in = zeros(padded_in_rows * n);
        for (dst, (&inp, &rm)) in diff_in
            .iter_mut()
            .zip(padded_inter.iter().zip(r_in.iter()))
        {
            *dst = inp - rm;
        }
        net.stats.elements.differences += net.openings(padded_in_rows, 1);

        let mut tw_evals = zeros(padded_in_rows * n);
        for tile_id in 0..total_tiles {
            let mut w_mat = vec![F(0); w * w];
            for r in 0..w {
                let sl = in_code.reveal(&diff_in[(tile_id * w + r) * n..(tile_id * w + r + 1) * n]);
                if let Some(ref mut tr) = net.transcript {
                    tr.opened_differences.push(sl.clone());
                }
                w_mat[r * w..(r + 1) * w].copy_from_slice(&sl);
            }
            for k_col in 0..w {
                let mut col_slots = vec![F(0); w];
                for r in 0..w {
                    col_slots[r] = w_mat[r * w + k_col];
                }
                for fault in &opts.faults {
                    if let ByzantineFault::KingCorruptTransform { king, delta } = *fault
                        && king < n
                        && tile_id == 0
                        && k_col == 0
                    {
                        col_slots[0] = col_slots[0] + delta;
                    }
                }
                let ev = public_share_from_basis(basis_pw, n, w, &col_slots);
                tw_evals[(tile_id * w + k_col) * n..(tile_id * w + k_col + 1) * n]
                    .copy_from_slice(&ev);
            }
        }

        // Bilinear `(theta, psi)` transpose verification over `GF(3329^11)` at degree `<= D + w - 1 <= |H| - 1`!
        if opts.checks.verify_transform {
            let pub_code = Code::new(n, w, w - 1);
            net.all_to_all_bytes(32 + 2 * EXT_BYTES);
            let coins = Ext::sample_shake(
                b"pqtr/mpc/v1/transpose-bilinear",
                &[&(padded_in_rows as u64).to_le_bytes()],
                total_tiles + 2 * w,
            );
            let tile_weights = &coins[..total_tiles];
            let theta_vec = &coins[total_tiles..total_tiles + w];
            let psi_vec = &coins[total_tiles + w..total_tiles + 2 * w];

            // Blind `Phi_inter` and `tilde_Phi` consistently using a random `w x w` Ext matrix `B_blind`!
            let b_blind = Ext::random(w * w);
            let mut blind_inter_slots = vec![Ext::ZERO; w];
            let mut blind_intra_slots = vec![Ext::ZERO; w];
            for r in 0..w {
                for k_col in 0..w {
                    let b_rk = b_blind[r * w + k_col];
                    blind_inter_slots[k_col] = blind_inter_slots[k_col] + theta_vec[r] * b_rk;
                    blind_intra_slots[r] = blind_intra_slots[r] + psi_vec[k_col] * b_rk;
                }
            }
            let mut phi_inter = in_code.share_ext(&blind_inter_slots).to_vec();
            let mut tilde_phi = pub_code.share_ext(&blind_intra_slots).to_vec();

            for tile_id in 0..total_tiles {
                let tw = tile_weights[tile_id];
                for r in 0..w {
                    let wt_r = tw * theta_vec[r];
                    let row_in = &diff_in[(tile_id * w + r) * n..(tile_id * w + r + 1) * n];
                    for i in 0..n {
                        phi_inter[i] = phi_inter[i] + wt_r.scale(row_in[i]);
                    }
                }
                for k_col in 0..w {
                    let wt_k = tw * psi_vec[k_col];
                    let row_out = &tw_evals[(tile_id * w + k_col) * n..(tile_id * w + k_col + 1) * n];
                    for i in 0..n {
                        tilde_phi[i] = tilde_phi[i] + wt_k.scale(row_out[i]);
                    }
                }
            }

            let deg_ok =
                in_code.check_degree_ext(&phi_inter) && pub_code.check_degree_ext(&tilde_phi);
            let inter_slots = in_code.reveal_ext(&phi_inter);
            let intra_slots = pub_code.reveal_ext(&tilde_phi);
            let mut lhs = Ext::ZERO;
            let mut rhs = Ext::ZERO;
            for r in 0..w {
                lhs = lhs + theta_vec[r] * intra_slots[r];
            }
            for k_col in 0..w {
                rhs = rhs + psi_vec[k_col] * inter_slots[k_col];
            }

            if !deg_ok || lhs != rhs {
                let culprit = find_transform_culprit(&opts.faults, 0, n);
                return Err(AbortReport::single(AbortReason::TransformCheckFailed, culprit));
            }
        }

        // Return `r_out + tw_evals` in tile-major `(tile_id * w + k_col) * n` layout!
        let mut out_tiles = zeros(padded_in_rows * n);
        for (dst, (&ro, &tw)) in out_tiles.iter_mut().zip(r_out.iter().zip(tw_evals.iter())) {
            *dst = ro + tw;
        }
        Ok(out_tiles)
    }

    /// Sparse zero-slot patch announcement from kings (`(row, slot, inv)`: 4 bytes per retried zero slot).
    fn record_zero_patches(net: &mut Network, zero_count: usize) {
        // 2 bytes index + 2 bytes scalar inverse `U_spare(β_j)` folded into king round packet.
        net.announce_zero_slots(2 * zero_count);
    }

    fn verify_batch_ek_echo(
        self,
        keys: &[GeneratedKey],
        opts: &GenOptions,
        net: &mut Network,
    ) -> Result<Vec<Hash>, AbortReport> {
        let mut canonical_buf = Vec::with_capacity(keys.len() * 1184);
        for k in keys {
            canonical_buf.extend_from_slice(&k.ek);
        }
        let canonical_hash = sha3_256(&[b"pqtr/mpc/v1/ek-batch", &canonical_buf]);

        let mut per_validator = vec![canonical_hash; self.n];
        let mut equivocating_kings = Vec::new();
        for fault in &opts.faults {
            if let ByzantineFault::KingEquivocateEk { king, key_idx } = *fault
                && king < self.n
                && key_idx < keys.len()
            {
                equivocating_kings.push(king);
                let mut alt_buf = canonical_buf.clone();
                alt_buf[key_idx * 1184] ^= 0x01;
                let alt_hash = sha3_256(&[b"pqtr/mpc/v1/ek-batch", &alt_buf]);
                for i in (1..self.n).step_by(2) {
                    per_validator[i] = alt_hash;
                }
            }
        }

        if opts.checks.verify_ek_echo {
            net.all_to_all_bytes(32);
            let first = per_validator[0];
            if per_validator.iter().any(|h| !bool::from(h.ct_eq(&first))) {
                return Err(AbortReport::many(
                    AbortReason::PublicKeyEquivocation,
                    equivocating_kings,
                ));
            }
        }

        Ok(per_validator)
    }
}

// --- Internal helpers ---

fn fault_owned_by(fault: &ByzantineFault, slashed: &[usize]) -> bool {
    let owner = match *fault {
        ByzantineFault::BadCoinReveal { party }
        | ByzantineFault::SilentValidator { party } => party,
        ByzantineFault::MalformedRandomDeal { dealer }
        | ByzantineFault::NonZeroSlotMaskDeal { dealer, .. }
        | ByzantineFault::MismatchedTransformPair { dealer, .. } => dealer,
        ByzantineFault::CorruptSquareShareToKing { sender, .. }
        | ByzantineFault::CorruptEkShareToKing { sender, .. } => sender,
        ByzantineFault::KingAnnounceNonResidue { king }
        | ByzantineFault::KingBadBitRoot { king, .. }
        | ByzantineFault::KingFakeZeroSlot { king }
        | ByzantineFault::KingInconsistentEval { king }
        | ByzantineFault::KingCorruptTransform { king, .. }
        | ByzantineFault::KingCorruptEk { king, .. }
        | ByzantineFault::KingEquivocateEk { king, .. } => king,
    };
    slashed.contains(&owner)
}

fn find_ek_king_culprit(faults: &[ByzantineFault], key_idx: usize, n: usize) -> usize {
    for f in faults {
        match *f {
            ByzantineFault::KingCorruptEk {
                king, key_idx: fk, ..
            } if king < n && fk == key_idx => return king,
            ByzantineFault::CorruptEkShareToKing { sender, .. } if sender < n => return sender,
            _ => {}
        }
    }
    key_idx % n
}

fn find_transform_culprit(faults: &[ByzantineFault], default_king: usize, n: usize) -> usize {
    for f in faults {
        match *f {
            ByzantineFault::KingCorruptTransform { king, .. } if king < n => return king,
            ByzantineFault::MismatchedTransformPair { dealer, .. } if dealer < n => return dealer,
            _ => {}
        }
    }
    default_king
}

fn cbd2_from_bits(bits: &[F], out: &mut [F], n: usize) {
    assert_eq!(bits.len(), 4 * out.len());
    for (row, block) in out.chunks_exact_mut(n).zip(bits.chunks_exact(4 * n)) {
        for i in 0..n {
            row[i] = block[i] + block[n + i] - block[2 * n + i] - block[3 * n + i];
        }
    }
}

fn pack_z_bytes_from_bits(bits: &[F], out: &mut [F], n: usize) {
    assert_eq!(bits.len(), 8 * out.len());
    for (row, block) in out.chunks_exact_mut(n).zip(bits.chunks_exact(8 * n)) {
        row.fill(F(0));
        for plane in block.chunks_exact(n).rev() {
            for (v, &b) in row.iter_mut().zip(plane) {
                *v = *v + *v + b;
            }
        }
    }
}

fn add_matrix_product_strided(matrix: &Matrix, s_hat: &[F], t_hat: &mut [F], n: usize) {
    for row_i in 0..3 {
        for col_j in 0..3 {
            let a = &matrix.0[3 * row_i + col_j];
            for pair_idx in 0..128 {
                let k0 = 2 * pair_idx;
                let k1 = k0 + 1;
                let gamma = ring::base_gamma(pair_idx);
                let ak0 = a[k0];
                let ak1 = a[k1];
                let b0 = &s_hat[(256 * col_j + k0) * n..(256 * col_j + k0 + 1) * n];
                let b1 = &s_hat[(256 * col_j + k1) * n..(256 * col_j + k1 + 1) * n];
                let (_, t_from) = t_hat.split_at_mut((256 * row_i + k0) * n);
                let (t0, t_rest) = t_from.split_at_mut(n);
                let t1 = &mut t_rest[..n];
                for p in 0..n {
                    t0[p] = t0[p] + ak0 * b0[p] + gamma * (ak1 * b1[p]);
                    t1[p] = t1[p] + ak0 * b1[p] + ak1 * b0[p];
                }
            }
        }
    }
}

fn add_ztag_product_strided(a_z: &[F; 256], b_hat: &[F], tz_hat: &mut [F], n: usize) {
    for pair_idx in 0..128 {
        let k0 = 2 * pair_idx;
        let k1 = k0 + 1;
        let gamma = ring::base_gamma(pair_idx);
        let ak0 = a_z[k0];
        let ak1 = a_z[k1];
        let b0 = &b_hat[k0 * n..(k0 + 1) * n];
        let b1 = &b_hat[k1 * n..(k1 + 1) * n];
        let (_, t_from) = tz_hat.split_at_mut(k0 * n);
        let (t0, t_rest) = t_from.split_at_mut(n);
        let t1 = &mut t_rest[..n];
        for p in 0..n {
            t0[p] = t0[p] + ak0 * b0[p] + gamma * (ak1 * b1[p]);
            t1[p] = t1[p] + ak0 * b1[p] + ak1 * b0[p];
        }
    }
}

/// Evaluate Lagrange basis polynomials of base-field points `xs` at extension-field point `tau`.
fn lagrange_ext_at_base_points(xs: &[F], tau: Ext) -> Vec<Ext> {
    let inv_weights = crate::sharing::weights(xs);
    let m = xs.len();
    let mut out = vec![Ext::ONE; m];
    let mut pref = Ext::ONE;
    for i in 0..m {
        out[i] = pref;
        pref = pref * (tau - Ext::from_base(xs[i]));
    }
    let mut suff = Ext::ONE;
    for i in (0..m).rev() {
        out[i] = (out[i] * suff).scale(inv_weights[i]);
        suff = suff * (tau - Ext::from_base(xs[i]));
    }
    out
}
