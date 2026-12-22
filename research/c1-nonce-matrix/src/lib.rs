//! C1'': one post-decision message for any identity, by a matrix of nonce syndromes.
//!
//! A prototype of the release path only. It reuses the ring, Gaussian sampler, Shamir code, V3S
//! dealing and the identity-based encryption of `pqtr-c1` (C1 v2) without changing them. The
//! master key is dealt by a trusted sampler here; the DKG is v2's and is not what C1'' changes.
//!
//! Per pool, the committee deals one wide perturbation `(p0, p1)^(0)` and `d_bar` narrow ones
//! `(p0, p1)^(j)`. At dealing time the validators certify the syndromes
//! `W = [w_0 | w_1 .. w_dbar]`, `w_j = p0^(j) + a p1^(j)`. Nothing else happens before the
//! decision. For a decided identity `id`:
//!
//! - `u = (u_1 .. u_dbar)` and `x_id` are short Gaussians from a hash of `(pool, id, W)`;
//! - `w_id = w_0 + sum_j u_j w_j + h_id x_id`, `(c0, c1) = Decomp(t - w_id)`;
//! - validator `i` sends the one value `z1_i = [p1^(0)]_i + sum_j u_j [p1^(j)]_i + c0 [s]_i`;
//! - the combiner decodes `z1` and completes the key `(z0, z1, c0, x_id)` for v2's
//!   `F_id = [1 | a | b | h_id]`. Encryption and decryption are v2's, unchanged.
#![forbid(unsafe_code)]

use pqtr_c1::dealing::{self, DealingSpec, Received};
use pqtr_c1::field::ModCtx;
use pqtr_c1::gauss::{GaussianSampler, ShakeRng};
use pqtr_c1::ibe::{self, IdentityKey, MasterPubKey, Mpk};
use pqtr_c1::msg::{Hasher, Roster, ValidatorKeys};
use pqtr_c1::params::{C1Params, Setup, V3S_ROWS};
use pqtr_c1::ring::{NttPoly, Poly, RingCtx};
use pqtr_c1::shamir::ShamirCtx;
use pqtr_c1::v3s::{self, SessionId, SessionKind, V3sSpec};
use pqtr_core::{Hash, sig};
use std::time::{Duration, Instant};

/// The widths C1'' adds to a C1 v2 profile. They are fixed by the trapdoor that the security
/// proof plants in the nonce matrix (`scripts/params.py`); the protocol never holds a trapdoor.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct NmParams {
    pub name: &'static str,
    /// Narrow perturbation pairs dealt per pool.
    pub d_bar: usize,
    /// Per-dealer width of each narrow perturbation.
    pub sigma_e_deal: f64,
    /// Width of each `u_j`.
    pub sigma_u: f64,
    /// Width of the public identity component `x_id`.
    pub sigma_x: f64,
    /// Cap on `max_zeta sum_j |u_j(zeta)|^2 / (d sigma_u^2)` over the complex roots `zeta` of
    /// `X^d + 1`; a draw over the cap is re-hashed (about one draw in 20).
    pub tau: f64,
    /// Bits dropped from the ciphertext block `u2`. `z3 = x_id` has no dealer slack, so more
    /// can be dropped than in v2.
    pub nu_u2: u32,
    /// Factor on v2's wide dealing width `sigma_p_deal` that this variant needs.
    pub mask_scale: f64,
}

impl NmParams {
    /// Five narrow pairs. Proof trapdoor: approximate gadget of base 2^11, the 3 low of 6
    /// entries cut (`[d1 | d2 | F - [d1 | d2] T]`, 3 gadget columns). The wide width grows by
    /// 0.03 bits to absorb the preimage error.
    pub const G5: Self = Self {
        name: "G5 (approximate gadget b=2^11, k=6, l=3)",
        d_bar: 5,
        sigma_e_deal: 9.951_130_328_233_216,
        sigma_u: 3_280_145.337_803_724_7,
        sigma_x: 3_967_279_166.778_426_6,
        tau: 19.55,
        nu_u2: 13,
        mask_scale: 1.021_565_064_465_618_7,
    };

    /// Six narrow pairs, v2's wide width unchanged. Approximate gadget of base 2^9, 3 of 7
    /// entries cut.
    pub const G6: Self = Self {
        name: "G6 (approximate gadget b=2^9, k=7, l=3)",
        d_bar: 6,
        sigma_u: 888_970.733_184_110_6,
        tau: 21.40,
        mask_scale: 1.0,
        ..Self::G5
    };

    /// Ten narrow pairs: the literal transposition of Ringtail's `D = [A-bar | G - A-bar T]`
    /// with an exact gadget of base 2^8.
    pub const G10: Self = Self {
        name: "G10 (exact gadget b=2^8, k=8)",
        d_bar: 10,
        sigma_u: 550_436.743_428_678,
        tau: 28.25,
        mask_scale: 1.0,
        ..Self::G5
    };

    /// 48 narrow pairs at Ringtail's 128-bit `sigma_u = 2^27.2`: the shape the first sketch of
    /// C1'' assumed. For byte and time measurements only (its worst-case noise does not fit).
    pub const R48: Self = Self {
        name: "R48 (48 columns, sigma_u = 2^27.2)",
        d_bar: 48,
        sigma_u: 154_174_566.0,
        tau: 81.43,
        mask_scale: 1.0,
        ..Self::G5
    };
}

pub struct Ctx {
    pub setup: Setup,
    pub ring: RingCtx,
    pub shamir: ShamirCtx,
    pub nm: NmParams,
}

impl Ctx {
    pub fn new(base: C1Params, n: usize, f: usize, nm: NmParams) -> Self {
        let params = C1Params {
            nu_u2: nm.nu_u2,
            sigma_p_deal: base.sigma_p_deal * nm.mask_scale,
            ..base
        };
        let mut setup = Setup::new(params, n, f);
        // Keeps these dealing sessions apart from any C1 v2 session.
        setup.chain_id = 0xC1_22;
        Self {
            ring: RingCtx::new(params),
            shamir: ShamirCtx::new(params.q, n),
            setup,
            nm,
        }
    }

    pub fn d(&self) -> usize {
        self.ring.d
    }

    /// Euclidean bound for `KeyValid`: v2's bound with the dealt `p3` replaced by the public
    /// `x_id`, plus the worst-case narrow part.
    /// The bounds `ibe::key_valid` checks. `c0` is a high part of `Decomp` here too. This
    /// scheme's last block is a derived vector, not a dealt mask, and no bound of its own has
    /// been derived for it: it is bounded by `B_z` alone, as before.
    pub fn key_bounds(&self) -> ibe::KeyBounds {
        ibe::KeyBounds {
            b_z: self.b_z(),
            c0_inf: self.setup.params.m_decomp(),
            b_3: self.b_z(),
        }
    }

    pub fn b_z(&self) -> f64 {
        let p = &self.setup.params;
        let d = self.d() as f64;
        // As `Setup::b_z`: f dealers at the V3S slack plus f + 1 honest ones.
        let worst = (self.setup.f as f64) * p.gamma_key + 1.5 * ((self.setup.f + 1) as f64).sqrt();
        let l_p = worst * p.sigma_p_deal * d.sqrt();
        // ||P u|| <= ||P||_F sqrt(tau d) sigma_u under the cap on u.
        let narrow = worst
            * self.nm.sigma_e_deal
            * (2.0 * d * self.nm.d_bar as f64).sqrt()
            * (self.nm.tau * d).sqrt()
            * self.nm.sigma_u;
        let half = l_p + narrow;
        let c1 = (p.beta() as f64) * 0.5 * d.sqrt();
        let c0 = (p.m_decomp() as f64) * d.sqrt();
        let x = 1.2 * self.nm.sigma_x * d.sqrt();
        let z0 = half + c1;
        1.01 * (z0 * z0 + half * half + c0 * c0 + x * x).sqrt()
    }
}

/// The master key of the prototype: sampled in one place and Shamir-shared at degree `f`.
pub struct MasterKey {
    pub mpk: Mpk,
    pub s: Poly,
    pub s_prime: Poly,
    /// `[s]_i`, what a validator holds.
    pub s_shares: Vec<Poly>,
    /// `[s']_i`; the compact release never uses it. Kept to check the relation between a
    /// released key and the certified syndromes.
    pub s_prime_shares: Vec<Poly>,
}

pub fn trusted_master_key(ctx: &Ctx, rng: &mut ShakeRng) -> MasterKey {
    let ring = &ctx.ring;
    let p = &ctx.setup.params;
    // The sum of n honest DKG dealings of width sigma_s_deal.
    let sampler = GaussianSampler::new(p.sigma_s_deal * (ctx.setup.n as f64).sqrt());
    let s = sampler.sample_poly(ring.m, ring.d, rng);
    let s_prime = sampler.sample_poly(ring.m, ring.d, rng);
    let rho_a = rng.next_bytes32();
    let rho_t = rng.next_bytes32();
    let a = ring.expand_a(&rho_a);
    let b = ring.sub(
        &ring.constant(p.beta() % p.q),
        &ring.add(&ring.mul(&a, &s), &s_prime),
    );
    let deg = ctx.setup.degree();
    let to_polys = |rows: Vec<Vec<u64>>| rows.into_iter().map(Poly).collect::<Vec<_>>();
    let s_shares = to_polys(ctx.shamir.share(&s.0, deg, rng));
    let s_prime_shares = to_polys(ctx.shamir.share(&s_prime.0, deg, rng));
    MasterKey {
        mpk: Mpk::new(ring, MasterPubKey { rho_a, rho_t, b }),
        s,
        s_prime,
        s_shares,
        s_prime_shares,
    }
}

/// Narrow perturbation pairs per V3S block. `pqtr-c1`'s challenge matrix supports at most
/// 16,384 coordinates per block, which is two pairs at degree 4096.
pub const NARROW_PAIRS_PER_BLOCK: usize = 2;

/// The dealing session of one C1'' pool: a wide block `(p0, p1)^(0)` and narrow blocks holding
/// `(p0, p1)^(1..=d_bar)`, two pairs to a block, each block with its own width and V3S proof.
pub fn prep_spec(ctx: &Ctx, pool: u64) -> DealingSpec {
    let p = &ctx.setup.params;
    let block = |dim: usize, sigma_deal: f64| V3sSpec {
        rows: V3S_ROWS,
        dim,
        sigma_deal,
        degree: ctx.setup.degree(),
    };
    let mut blocks = vec![block(2 * p.d, p.sigma_p_deal)];
    let mut left = ctx.nm.d_bar;
    while left > 0 {
        let pairs = left.min(NARROW_PAIRS_PER_BLOCK);
        blocks.push(block(2 * p.d * pairs, ctx.nm.sigma_e_deal));
        left -= pairs;
    }
    DealingSpec {
        session: SessionId {
            kind: SessionKind::Prep,
            chain: ctx.setup.chain_id,
            epoch: ctx.setup.epoch,
            pool,
        },
        blocks,
        dealers: ctx.setup.committee(pool),
        q_bits: p.q_bits,
    }
}

/// One validator's share of a pool: `p0[j], p1[j]` for `j = 0` (wide) and `1..=d_bar` (narrow).
#[derive(Clone)]
pub struct PoolShare {
    pub p0: Vec<Poly>,
    pub p1: Vec<Poly>,
}

impl PoolShare {
    fn zero(ctx: &Ctx) -> Self {
        let z = vec![ctx.ring.zero(); 1 + ctx.nm.d_bar];
        Self {
            p0: z.clone(),
            p1: z,
        }
    }

    /// Add the x-shares of one dealer (`blocks[0]`: wide, the rest: narrow, in order).
    fn add_dealing(&mut self, ctx: &Ctx, blocks: &[Vec<u64>]) {
        let d = ctx.d();
        let m = ctx.ring.m;
        let add = |dst: &mut Poly, src: &[u64]| {
            for (x, &y) in dst.0.iter_mut().zip(src) {
                *x = m.add(*x, y);
            }
        };
        add(&mut self.p0[0], &blocks[0][..d]);
        add(&mut self.p1[0], &blocks[0][d..]);
        let mut j = 0;
        for block in &blocks[1..] {
            for pair in block.chunks(2 * d) {
                add(&mut self.p0[1 + j], &pair[..d]);
                add(&mut self.p1[1 + j], &pair[d..]);
                j += 1;
            }
        }
        debug_assert_eq!(j, ctx.nm.d_bar);
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct DealingStats {
    pub dealers: usize,
    /// One dealer's broadcast: its V3S proofs, roots and signature.
    pub header_bytes: usize,
    /// One dealer's private message to one validator.
    pub envelope_bytes: usize,
    pub deal_cpu: Duration,
    pub receive_cpu: Duration,
    pub receives: usize,
}

impl DealingStats {
    /// What one validator receives for the pool.
    pub fn received_per_validator(&self) -> usize {
        self.dealers * (self.header_bytes + self.envelope_bytes)
    }
}

pub fn header_wire_bytes(spec: &DealingSpec) -> usize {
    let proofs: usize = spec
        .blocks
        .iter()
        .map(|b| v3s::proof_wire_bytes(b, spec.q_bits))
        .sum();
    25 + 4 + proofs + 32 + 32 + sig::SIG_LEN
}

/// Run one dealing session with honest dealers. Every validator in `receivers` checks every
/// dealing exactly as a v2 validator does (`dealing::receive`) and `on_share` gets the accepted
/// x-shares. `dealers` limits how many committee members deal (for measuring one dealing of a
/// large profile); a pool is usable only when all of them did.
#[allow(clippy::too_many_arguments)] // a measurement harness: the setup, then what to run
pub fn run_dealing(
    spec: &DealingSpec,
    shamir: &ShamirCtx,
    roster: &Roster,
    keys: &[ValidatorKeys],
    receivers: &[usize],
    dealers: usize,
    threads: usize,
    rng: &mut ShakeRng,
    mut on_share: impl FnMut(usize, &[Vec<u64>]),
) -> DealingStats {
    let mut stats = DealingStats {
        header_bytes: header_wire_bytes(spec),
        ..Default::default()
    };
    for &j in spec.dealers.iter().take(dealers) {
        let t = Instant::now();
        let secrets = dealing::sample_secrets(spec, shamir, rng);
        let dealt = dealing::deal(spec, shamir, &keys[j], &secrets, None, rng);
        stats.deal_cpu += t.elapsed();
        stats.dealers += 1;
        stats.envelope_bytes = dealt.envelopes[0].wire_bytes();
        let t = Instant::now();
        let chunk = receivers.len().div_ceil(threads.max(1)).max(1);
        let accepted: Vec<(usize, Vec<Vec<u64>>)> = std::thread::scope(|sc| {
            let handles: Vec<_> = receivers
                .chunks(chunk)
                .map(|part| {
                    let dealt = &dealt;
                    sc.spawn(move || {
                        part.iter()
                            .map(|&i| {
                                let got = dealing::receive(
                                    spec,
                                    shamir,
                                    roster,
                                    &keys[i],
                                    &dealt.header,
                                    Some(&dealt.envelopes[i]),
                                );
                                match got {
                                    Received::Accepted(blocks) => (i, blocks),
                                    _ => panic!("an honest dealing was not accepted"),
                                }
                            })
                            .collect::<Vec<_>>()
                    })
                })
                .collect();
            handles
                .into_iter()
                .flat_map(|h| h.join().expect("receiver thread"))
                .collect()
        });
        // Wall time times the threads that were busy: an upper estimate of the CPU time.
        stats.receive_cpu += t.elapsed() * (threads.max(1).min(receivers.len()) as u32);
        stats.receives += receivers.len();
        for (i, blocks) in &accepted {
            on_share(*i, blocks);
        }
    }
    stats
}

/// Prep of one C1'' pool for all validators.
pub fn run_prep(
    ctx: &Ctx,
    roster: &Roster,
    keys: &[ValidatorKeys],
    pool: u64,
    threads: usize,
    rng: &mut ShakeRng,
) -> (Vec<PoolShare>, DealingStats) {
    let spec = prep_spec(ctx, pool);
    let all: Vec<usize> = (0..ctx.setup.n).collect();
    let mut shares = vec![PoolShare::zero(ctx); ctx.setup.n];
    let stats = run_dealing(
        &spec,
        &ctx.shamir,
        roster,
        keys,
        &all,
        spec.dealers.len(),
        threads,
        rng,
        |i, blocks| shares[i].add_dealing(ctx, blocks),
    );
    (shares, stats)
}

/// Add to every validator's pool share a fresh sharing of one more dealing with the given
/// widths, without proofs. Measurement only: it stands in for dealings that pass V3S at a
/// multiple of the honest norm.
pub fn add_dealing_at_width(
    ctx: &Ctx,
    shares: &mut [PoolShare],
    sigma_wide: f64,
    sigma_narrow: f64,
    rng: &mut ShakeRng,
) {
    let d = ctx.d();
    let deg = ctx.setup.degree();
    let wide = GaussianSampler::new(sigma_wide).sample_vec_mod_q(ctx.ring.m, 2 * d, rng);
    let narrow =
        GaussianSampler::new(sigma_narrow).sample_vec_mod_q(ctx.ring.m, 2 * d * ctx.nm.d_bar, rng);
    let wide_sh = ctx.shamir.share(&wide, deg, rng);
    let narrow_sh = ctx.shamir.share(&narrow, deg, rng);
    for (i, sh) in shares.iter_mut().enumerate() {
        // `add_dealing` splits any narrow block into pairs.
        sh.add_dealing(ctx, &[wide_sh[i].clone(), narrow_sh[i].clone()]);
    }
}

/// Validator `i`'s shares of the `1 + d_bar` syndromes: `[p0^(j)]_i + a [p1^(j)]_i`. Sent once,
/// when the pool is dealt; it does not depend on any identity.
pub fn w_share(ctx: &Ctx, mpk: &Mpk, share: &PoolShare) -> Vec<Poly> {
    share
        .p0
        .iter()
        .zip(&share.p1)
        .map(|(p0, p1)| ctx.ring.add(p0, &ctx.ring.mul(&mpk.a, p1)))
        .collect()
}

fn flatten(polys: &[Poly]) -> Vec<u64> {
    polys.iter().flat_map(|p| p.0.iter().copied()).collect()
}

fn rows_seed(tag: &'static [u8], parties: &[usize], rows: &[Vec<u64>]) -> Hash {
    let mut h = Hasher::new(tag);
    for (&i, r) in parties.iter().zip(rows) {
        h = h.u64(i as u64).u64s(r);
    }
    h.finish()
}

/// The value at 0 of the one polynomial of degree `<= f` on which at least `2f + 1` of the
/// rows lie, and the parties whose row does not count: those without `len` reduced elements,
/// which never reach the decoder, then those off the polynomial.
fn decode_rows(
    ctx: &Ctx,
    tag: &'static [u8],
    len: usize,
    parties: &[usize],
    rows: Vec<Vec<u64>>,
) -> Option<(Vec<u64>, Vec<usize>)> {
    if parties.len() != rows.len() {
        return None;
    }
    let q = ctx.ring.m.q;
    let (mut kept, mut kept_rows, mut off) = (Vec::new(), Vec::new(), Vec::new());
    for (&i, row) in parties.iter().zip(rows) {
        if row.len() == len && row.iter().all(|&c| c < q) {
            kept.push(i);
            kept_rows.push(row);
        } else {
            off.push(i);
        }
    }
    let refs: Vec<&[u64]> = kept_rows.iter().map(|r| r.as_slice()).collect();
    let seed = rows_seed(tag, &kept, &kept_rows);
    let dec = ctx
        .shamir
        .decode_interleaved(
            ctx.setup.degree(),
            ctx.setup.agree_min(),
            &kept,
            &refs,
            &seed,
        )
        .ok()?;
    off.extend(dec.off.iter().map(|&r| kept[r]));
    Some((dec.value_at_zero, off))
}

/// The certified syndromes: the one polynomial of degree `<= f` on which at least `2f + 1` of
/// the broadcast shares lie, evaluated at 0. Also the parties whose share is malformed or off it.
pub fn certify_w(
    ctx: &Ctx,
    parties: &[usize],
    shares: &[Vec<Poly>],
) -> Option<(Vec<Poly>, Vec<usize>)> {
    // The length of each polynomial, not only of the whole: flattening would hide it.
    let shaped = |s: &[Poly]| s.iter().all(|p| p.0.len() == ctx.d());
    let rows = shares
        .iter()
        .map(|s| if shaped(s) { flatten(s) } else { Vec::new() })
        .collect();
    let len = (1 + ctx.nm.d_bar) * ctx.d();
    let (w, off) = decode_rows(ctx, b"c1nm/w-cert", len, parties, rows)?;
    let w = w.chunks(ctx.d()).map(|c| Poly(c.to_vec())).collect();
    Some((w, off))
}

pub fn w_digest(ctx: &Ctx, pool: u64, w: &[Poly]) -> Hash {
    let mut h = Hasher::new(b"c1nm/W")
        .u64(ctx.setup.chain_id)
        .u64(ctx.setup.epoch)
        .u64(pool);
    for col in w {
        h = h.u64s(&col.0);
    }
    h.finish()
}

/// Everything derived from the random oracle for one `(pool, identity, W)`.
#[derive(Clone)]
pub struct Derived {
    pub u: Vec<Poly>,
    pub x_id: Poly,
    /// How many draws of `u` were discarded by the spectral cap.
    pub rehashes: u32,
}

fn fft(re: &mut [f64], im: &mut [f64]) {
    let n = re.len();
    let bits = n.trailing_zeros();
    for i in 0..n {
        let j = i.reverse_bits() >> (usize::BITS - bits);
        if i < j {
            re.swap(i, j);
            im.swap(i, j);
        }
    }
    let mut len = 2;
    while len <= n {
        let ang = 2.0 * std::f64::consts::PI / len as f64;
        for start in (0..n).step_by(len) {
            for k in 0..len / 2 {
                let (s, c) = (ang * k as f64).sin_cos();
                let (a, b) = (start + k, start + k + len / 2);
                let (tr, ti) = (re[b] * c - im[b] * s, re[b] * s + im[b] * c);
                re[b] = re[a] - tr;
                im[b] = im[a] - ti;
                re[a] += tr;
                im[a] += ti;
            }
        }
        len <<= 1;
    }
}

/// `|p(zeta)|^2` at the `d` complex roots `zeta` of `X^d + 1`: the eigenvalues of
/// `M(p)^T M(p)` for the negacyclic matrix of `p`.
pub fn embedding_sq(m: ModCtx, p: &Poly) -> Vec<f64> {
    let d = p.0.len();
    let mut re = vec![0.0f64; d];
    let mut im = vec![0.0f64; d];
    for k in 0..d {
        let x = m.to_centered(p.0[k]) as f64;
        let (s, c) = (std::f64::consts::PI * k as f64 / d as f64).sin_cos();
        re[k] = x * c;
        im[k] = x * s;
    }
    fft(&mut re, &mut im);
    re.iter().zip(&im).map(|(a, b)| a * a + b * b).collect()
}

/// `max_zeta sum_j |u_j(zeta)|^2`: the largest eigenvalue of `M M^T` for
/// `M = [M(u_1) | .. | M(u_dbar)]`.
pub fn joint_spectral_sq(m: ModCtx, u: &[Poly]) -> f64 {
    let mut acc = vec![0.0f64; u[0].0.len()];
    for uj in u {
        for (a, e) in acc.iter_mut().zip(embedding_sq(m, uj)) {
            *a += e;
        }
    }
    acc.into_iter().fold(0.0, f64::max)
}

/// `H_u(pool, id, W)` and `H_x(pool, id, W)`.
pub fn derive(ctx: &Ctx, pool: u64, id: &[u8], w_digest: &Hash) -> Derived {
    let nm = &ctx.nm;
    let pool_b = pool.to_le_bytes();
    let cap = nm.tau * ctx.d() as f64 * nm.sigma_u * nm.sigma_u;
    let u_sampler = GaussianSampler::new(nm.sigma_u);
    let mut ctr = 0u32;
    let u = loop {
        let mut rng =
            ShakeRng::from_parts(&[b"c1nm/H_u", &pool_b, id, w_digest, &ctr.to_le_bytes()]);
        let u: Vec<Poly> = (0..nm.d_bar)
            .map(|_| u_sampler.sample_poly(ctx.ring.m, ctx.d(), &mut rng))
            .collect();
        if joint_spectral_sq(ctx.ring.m, &u) <= cap {
            break u;
        }
        ctr += 1;
    };
    let mut rng = ShakeRng::from_parts(&[b"c1nm/H_x", &pool_b, id, w_digest]);
    let x_id = GaussianSampler::new(nm.sigma_x).sample_poly(ctx.ring.m, ctx.d(), &mut rng);
    Derived {
        u,
        x_id,
        rehashes: ctr,
    }
}

/// `w_id = w_0 + sum_j u_j w_j + h_id x_id`. Public: anyone computes it from the certified `W`
/// and the identity.
pub fn w_id(ctx: &Ctx, w: &[Poly], dv: &Derived, h_id: &NttPoly) -> Poly {
    let ring = &ctx.ring;
    let mut acc = w[0].clone();
    for (wj, uj) in w[1..].iter().zip(&dv.u) {
        acc = ring.add(&acc, &ring.mul(&ring.ntt(wj), uj));
    }
    ring.add(&acc, &ring.mul(h_id, &dv.x_id))
}

/// The public part of a release: what every validator and the combiner derive on their own.
pub struct ReleaseCtx {
    pub id: Vec<u8>,
    pub h_id: NttPoly,
    pub dv: Derived,
    pub c0: Poly,
    u_ntt: Vec<NttPoly>,
    c0_ntt: NttPoly,
}

pub fn release_ctx(ctx: &Ctx, mpk: &Mpk, pool: u64, w: &[Poly], id: &[u8]) -> ReleaseCtx {
    let ring = &ctx.ring;
    let h_id = ring.expand_h_id(id);
    let dv = derive(ctx, pool, id, &w_digest(ctx, pool, w));
    let (c0, _c1) = ring.decomp(&ring.sub(&mpk.t, &w_id(ctx, w, &dv, &h_id)));
    ReleaseCtx {
        id: id.to_vec(),
        u_ntt: dv.u.iter().map(|u| ring.ntt(u)).collect(),
        c0_ntt: ring.ntt(&c0),
        h_id,
        dv,
        c0,
    }
}

fn combine_linear(ctx: &Ctx, rc: &ReleaseCtx, pool: &[Poly], long_term: &Poly) -> Poly {
    let ring = &ctx.ring;
    let mut acc = ring.ntt_mul(&rc.c0_ntt, &ring.ntt(long_term));
    for (pj, uj) in pool[1..].iter().zip(&rc.u_ntt) {
        acc = ring.ntt_add(&acc, &ring.ntt_mul(uj, &ring.ntt(pj)));
    }
    ring.add(&pool[0], &ring.inv_ntt(&acc))
}

/// The one message of validator `i`: its share of `z1`. A local linear combination of
/// shares it already holds, with public coefficients.
pub fn release_share(ctx: &Ctx, rc: &ReleaseCtx, share: &PoolShare, s_share: &Poly) -> Poly {
    combine_linear(ctx, rc, &share.p1, s_share)
}

/// Validator `i`'s share of `z0 - c1`. Not sent; used to check the relation with `W`.
pub fn release_share_z0(
    ctx: &Ctx,
    rc: &ReleaseCtx,
    share: &PoolShare,
    s_prime_share: &Poly,
) -> Poly {
    combine_linear(ctx, rc, &share.p0, s_prime_share)
}

/// Decode `z1` from the release shares (at least `2f + 1` on one polynomial of degree `<= f`)
/// and complete the key. Returns the key and the senders whose share is malformed or off the
/// polynomial.
pub fn combine(
    ctx: &Ctx,
    mpk: &Mpk,
    rc: &ReleaseCtx,
    parties: &[usize],
    z1_shares: &[Poly],
) -> Option<(IdentityKey, Vec<usize>)> {
    let rows = z1_shares.iter().map(|p| p.0.clone()).collect();
    let (z1, off) = decode_rows(ctx, b"c1nm/rel", ctx.d(), parties, rows)?;
    let key = IdentityKey::complete(
        &ctx.ring,
        mpk,
        &rc.h_id,
        Poly(z1),
        rc.c0.clone(),
        rc.dv.x_id.clone(),
    );
    ibe::key_valid(&ctx.ring, mpk, &ctx.key_bounds(), &rc.id, &key).ok()?;
    Some((key, off))
}

/// Interpolate a degree-`f` sharing at 0 from its first `f + 1` shares.
pub fn open_at_zero(ctx: &Ctx, shares: &[Poly]) -> Poly {
    let k = ctx.setup.degree() + 1;
    let parties: Vec<usize> = (0..k).collect();
    let rows: Vec<&[u64]> = shares[..k].iter().map(|p| p.0.as_slice()).collect();
    Poly(
        ctx.shamir
            .interpolate_at_zero(&parties, &rows)
            .expect("distinct points"),
    )
}

/// Decryption noise of `key` on fresh ciphertexts: `(max, rms)` of the distance of each decoded
/// coefficient from its codeword (0 or q/2). Decoding fails when the distance reaches q/4.
pub fn decryption_noise(
    ctx: &Ctx,
    mpk: &Mpk,
    key: &IdentityKey,
    id: &[u8],
    trials: usize,
    rng: &mut ShakeRng,
) -> (f64, f64) {
    let half = (ctx.setup.params.q / 2) as f64;
    let (mut max, mut sum_sq, mut count) = (0.0f64, 0.0f64, 0usize);
    for _ in 0..trials {
        let ct = ibe::encrypt_with_seed(&ctx.ring, mpk, id, b"", b"", rng.next_bytes32());
        let raw = ibe::kem_decaps_raw(&ctx.ring, key, &ct.kem_bytes).expect("well-formed");
        for c in raw {
            let a = (c as f64).abs();
            let dist = a.min((half - a).abs());
            max = max.max(dist);
            sum_sq += dist * dist;
            count += 1;
        }
    }
    (max, (sum_sq / count as f64).sqrt())
}

/// One release on a pool as a fork attacker sees it: the public derivation and the combined
/// `z1`.
pub struct ForkView<'a> {
    pub rc: &'a ReleaseCtx,
    pub z1: &'a Poly,
}

/// What `d_bar + 2` releases of different identities on one pool give by linear algebra alone.
///
/// Subtracting the first release from the others leaves `d_bar + 1` equations
/// `sum_j (u_j^(k) - u_j^(0)) p1^(j) + (c0^(k) - c0^(0)) s = z1^(k) - z1^(0)`
/// in the `d_bar + 1` unknowns `(p1^(1..d_bar), s)`: a square system over `R_q`, solved slot by
/// slot in the NTT domain. Returns `s`, or `None` when a slot's matrix is singular or there are
/// too few releases.
pub fn fork_recover_s(ctx: &Ctx, views: &[ForkView]) -> Option<Poly> {
    let ring = &ctx.ring;
    let m = ring.m;
    let nvar = ctx.nm.d_bar + 1;
    if views.len() < nvar + 1 {
        return None;
    }
    let base = &views[0];
    let rhs_of = |v: &ForkView| ring.ntt(v.z1);
    let base_rhs = rhs_of(base);
    // rows[k][var] and rhs[k], each an NTT vector.
    let mut rows: Vec<Vec<NttPoly>> = Vec::new();
    let mut rhs: Vec<NttPoly> = Vec::new();
    let sub = |a: &NttPoly, b: &NttPoly| {
        NttPoly(a.0.iter().zip(&b.0).map(|(&x, &y)| m.sub(x, y)).collect())
    };
    for v in &views[1..=nvar] {
        let mut row: Vec<NttPoly> = (0..ctx.nm.d_bar)
            .map(|j| sub(&v.rc.u_ntt[j], &base.rc.u_ntt[j]))
            .collect();
        row.push(sub(&v.rc.c0_ntt, &base.rc.c0_ntt));
        rows.push(row);
        rhs.push(sub(&rhs_of(v), &base_rhs));
    }
    let mut s_ntt = vec![0u64; ring.d];
    for slot in 0..ring.d {
        let mut a: Vec<Vec<u64>> = (0..nvar)
            .map(|k| {
                let mut r: Vec<u64> = (0..nvar).map(|j| rows[k][j].0[slot]).collect();
                r.push(rhs[k].0[slot]);
                r
            })
            .collect();
        for col in 0..nvar {
            let piv = (col..nvar).find(|&r| a[r][col] != 0)?;
            a.swap(col, piv);
            let inv = m.inv(a[col][col])?;
            for x in a[col].iter_mut() {
                *x = m.mul(*x, inv);
            }
            for r in 0..nvar {
                if r != col && a[r][col] != 0 {
                    let fct = a[r][col];
                    for c in col..=nvar {
                        let t = m.mul(fct, a[col][c]);
                        a[r][c] = m.sub(a[r][c], t);
                    }
                }
            }
        }
        s_ntt[slot] = a[nvar - 1][nvar];
    }
    Some(ring.inv_ntt(&NttPoly(s_ntt)))
}

#[cfg(test)]
mod tests;
