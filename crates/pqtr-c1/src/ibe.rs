//! Encryption, key validity and decryption (spec §10), rank 1, `nu_b = 0`.
//!
//! `F_id = [1 | a | b | h_id]`, key `z = (z_full0, z1, c0, z3)` with `F_id z = t`.
//! Ciphertext `u0 = a r + e0`, `u1 = round(b r + e1)`, `u2 = round(h_id r + e2)`,
//! `v = round(t r + e' + Encode(seed))` on the first 256 coefficients.

use crate::gauss::{GaussianSampler, ShakeRng};
use crate::msg::Hasher;
use crate::pack::{pack_bits, pack_centered, unpack_bits, unpack_centered};
use crate::params::{C1Params, KEM_MSG_BITS};
use crate::ring::{NttPoly, Poly, RingCtx};
use pqtr_core::{Hash, body, shake256};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum C1Error {
    KeyEquation,
    KeyNorm,
    /// A coefficient of `c0` is above `M` in absolute value: not the high part of any `Decomp`.
    KeyHighPart,
    /// `||z3||_2` is above the bound on the identity-block mask of a combined key.
    KeyIdentityBlockNorm,
    MalformedCiphertext,
    MalformedKey,
    FoReencryptionMismatch,
    AeadOpenFailed(body::Error),
}

/// `mpk = (rho_a, rho_t, b)` with `b` at full precision.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MasterPubKey {
    pub rho_a: [u8; 32],
    pub rho_t: [u8; 32],
    pub b: Poly,
}

impl MasterPubKey {
    pub fn to_bytes(&self, params: &C1Params) -> Vec<u8> {
        let mut out = Vec::with_capacity(params.mpk_bytes());
        out.extend_from_slice(&self.rho_a);
        out.extend_from_slice(&self.rho_t);
        pack_bits(&self.b.0, params.q_bits, &mut out);
        out
    }

    pub fn from_bytes(params: &C1Params, bytes: &[u8]) -> Option<Self> {
        if bytes.len() != params.mpk_bytes() {
            return None;
        }
        Some(Self {
            rho_a: bytes[..32].try_into().ok()?,
            rho_t: bytes[32..64].try_into().ok()?,
            b: Poly(unpack_bits(
                &bytes[64..],
                params.d,
                params.q_bits,
                params.q,
            )?),
        })
    }
}

/// A master public key with its expansions.
#[derive(Clone, Debug)]
pub struct Mpk {
    pub key: MasterPubKey,
    pub a: NttPoly,
    pub b: NttPoly,
    pub t: Poly,
    pub digest: Hash,
}

impl Mpk {
    pub fn new(ring: &RingCtx, key: MasterPubKey) -> Self {
        let digest = Hasher::new(b"c1v2/mpk")
            .hash(&key.rho_a)
            .hash(&key.rho_t)
            .u64s(&key.b.0)
            .finish();
        Self {
            a: ring.expand_a(&key.rho_a),
            b: ring.ntt(&key.b),
            t: ring.expand_t(&key.rho_t),
            digest,
            key,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ciphertext {
    /// Packed `(u0, u1, u2, v)`.
    pub kem_bytes: Vec<u8>,
    /// Key-committing AEAD body.
    pub body: Vec<u8>,
}

impl Ciphertext {
    pub fn byte_len(&self) -> usize {
        self.kem_bytes.len() + self.body.len()
    }
}

/// `z = (z_full0, z1, c0, z3)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdentityKey {
    pub z_full0: Poly,
    pub z1: Poly,
    pub c0: Poly,
    pub z3: Poly,
}

impl Zeroize for IdentityKey {
    fn zeroize(&mut self) {
        self.z_full0.zeroize();
        self.z1.zeroize();
        self.c0.zeroize();
        self.z3.zeroize();
    }
}

impl IdentityKey {
    /// Build the key from `(z1, c0, z3)`: the first block is the one value that makes
    /// `F_id z = t` hold (spec §9 step 4).
    pub fn complete(
        ring: &RingCtx,
        mpk: &Mpk,
        h_id: &NttPoly,
        z1: Poly,
        c0: Poly,
        z3: Poly,
    ) -> Self {
        let az1 = ring.mul(&mpk.a, &z1);
        let bc0 = ring.mul(&mpk.b, &c0);
        let hz3 = ring.mul(h_id, &z3);
        let z_full0 = ring.sub(&mpk.t, &ring.add(&az1, &ring.add(&bc0, &hz3)));
        Self {
            z_full0,
            z1,
            c0,
            z3,
        }
    }

    /// The form a combiner posts: `(z1, c0, z3)` at their natural widths. The reader rebuilds
    /// the first block and checks the norm, so a posted key checks itself.
    pub fn to_posted_bytes(&self, ring: &RingCtx) -> Vec<u8> {
        let mut out = Vec::new();
        pack_centered(ring.m, &self.z1.0, &mut out);
        pack_centered(ring.m, &self.c0.0, &mut out);
        pack_centered(ring.m, &self.z3.0, &mut out);
        out
    }

    pub fn from_posted_bytes(
        ring: &RingCtx,
        mpk: &Mpk,
        id: &[u8],
        bytes: &[u8],
    ) -> Result<Self, C1Error> {
        let d = ring.d;
        let (z1, n1) = unpack_centered(ring.m, bytes, d).ok_or(C1Error::MalformedKey)?;
        let (c0, n2) = unpack_centered(ring.m, &bytes[n1..], d).ok_or(C1Error::MalformedKey)?;
        let (z3, n3) =
            unpack_centered(ring.m, &bytes[n1 + n2..], d).ok_or(C1Error::MalformedKey)?;
        if n1 + n2 + n3 != bytes.len() {
            return Err(C1Error::MalformedKey);
        }
        let h_id = ring.expand_h_id(id);
        Ok(Self::complete(
            ring,
            mpk,
            &h_id,
            Poly(z1),
            Poly(c0),
            Poly(z3),
        ))
    }
}

/// The bounds of `KeyValid` (`Setup::key_bounds`).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct KeyBounds {
    /// `B_z`, on the Euclidean norm of the four blocks together.
    pub b_z: f64,
    /// `M`, on every coefficient of `c0`.
    pub c0_inf: u64,
    /// `B_3`, on the Euclidean norm of `z3`.
    pub b_3: f64,
}

/// `KeyValid`: `F_id z = t`, `||z||_2 <= B_z`, `||c0||_inf <= M` and `||z3||_2 <= B_3`.
///
/// Every key the protocol combines satisfies the last two (`c0` is a high part of `Decomp`;
/// `z3` is a sum of dealt masks, each within the norm an accepted dealing proves). They are
/// checked because the decryption-failure bound of params.md §7.3 is a statement about keys
/// with these three bounds, not about every vector within `B_z`: a holder of the trapdoor can
/// move a multiple of `2^12` into `c0` at no visible cost in the total norm, and such a key
/// decodes honest ciphertexts wrongly (consistency-liveness.md Proposition K3 (b)).
pub fn key_valid(
    ring: &RingCtx,
    mpk: &Mpk,
    bounds: &KeyBounds,
    id: &[u8],
    key: &IdentityKey,
) -> Result<(), C1Error> {
    let d = ring.d;
    if [&key.z_full0, &key.z1, &key.c0, &key.z3]
        .iter()
        .any(|p| p.0.len() != d || p.0.iter().any(|&c| c >= ring.m.q))
    {
        return Err(C1Error::MalformedKey);
    }
    let h_id = ring.expand_h_id(id);
    let az1 = ring.mul(&mpk.a, &key.z1);
    let bc0 = ring.mul(&mpk.b, &key.c0);
    let hz3 = ring.mul(&h_id, &key.z3);
    let lhs = ring.add(&ring.add(&key.z_full0, &az1), &ring.add(&bc0, &hz3));
    if lhs != mpk.t {
        return Err(C1Error::KeyEquation);
    }
    let norm = ring
        .norm_sq(&[&key.z_full0, &key.z1, &key.c0, &key.z3])
        .sqrt();
    if norm > bounds.b_z {
        return Err(C1Error::KeyNorm);
    }
    if key
        .c0
        .0
        .iter()
        .any(|&c| ring.m.to_centered(c).unsigned_abs() > bounds.c0_inf)
    {
        return Err(C1Error::KeyHighPart);
    }
    if ring.norm_sq(&[&key.z3]).sqrt() > bounds.b_3 {
        return Err(C1Error::KeyIdentityBlockNorm);
    }
    Ok(())
}

fn fo_expand(
    mpk_digest: &Hash,
    id: &[u8],
    seed: &[u8; 32],
) -> (Zeroizing<[u8; 32]>, Zeroizing<[u8; 64]>) {
    let mut out = Zeroizing::new([0u8; 96]);
    shake256(
        &[
            b"c1v2/fo",
            mpk_digest,
            &(id.len() as u64).to_le_bytes(),
            id,
            seed,
        ],
        &mut *out,
    );
    let mut key = Zeroizing::new([0u8; 32]);
    let mut coins = Zeroizing::new([0u8; 64]);
    key.copy_from_slice(&out[..32]);
    coins.copy_from_slice(&out[32..]);
    (key, coins)
}

fn aead_context(mpk_digest: &Hash, id: &[u8], kem_bytes: &[u8], aad: &[u8]) -> Hash {
    Hasher::new(b"c1v2/aead-ad")
        .hash(mpk_digest)
        .bytes(id)
        .bytes(kem_bytes)
        .bytes(aad)
        .finish()
}

/// The encryption randomness, exposed so that tests can measure decryption noise.
pub struct EncRandomness {
    pub r: Poly,
    pub e0: Poly,
    pub e1: Poly,
    pub e2: Poly,
    pub e_prime: Poly,
}

pub fn sample_enc_randomness(ring: &RingCtx, coins: &[u8; 64]) -> EncRandomness {
    let sampler = GaussianSampler::new(ring.params.sigma_r);
    let mut rng = ShakeRng::from_parts(&[b"c1v2/enc-coins", coins]);
    let mut next = || sampler.sample_poly(ring.m, ring.d, &mut rng);
    EncRandomness {
        r: next(),
        e0: next(),
        e1: next(),
        e2: next(),
        e_prime: next(),
    }
}

/// Deterministic KEM encryption of the 256-bit `seed` under `coins`. Uses `b` exactly.
fn kem_encrypt(
    ring: &RingCtx,
    mpk: &Mpk,
    h_id: &NttPoly,
    seed: &[u8; 32],
    coins: &[u8; 64],
) -> Vec<u8> {
    let p = &ring.params;
    let m = ring.m;
    let rnd = sample_enc_randomness(ring, coins);
    let r_ntt = ring.ntt(&rnd.r);
    let u0 = ring.add(&ring.inv_ntt(&ring.ntt_mul(&mpk.a, &r_ntt)), &rnd.e0);
    let u1 = ring.add(&ring.inv_ntt(&ring.ntt_mul(&mpk.b, &r_ntt)), &rnd.e1);
    let u2 = ring.add(&ring.inv_ntt(&ring.ntt_mul(h_id, &r_ntt)), &rnd.e2);
    let t_ntt = ring.ntt(&mpk.t);
    let mut v = ring.add(&ring.inv_ntt(&ring.ntt_mul(&t_ntt, &r_ntt)), &rnd.e_prime);
    let half_q = p.q >> 1;
    for i in 0..KEM_MSG_BITS {
        let bit = ((seed[i >> 3] >> (i & 7)) & 1) as u64;
        v.0[i] = m.add(v.0[i], half_q & bit.wrapping_neg());
    }
    let drop = |x: &[u64], nu: u32| -> Vec<u64> { x.iter().map(|&c| m.bit_drop(c, nu)).collect() };
    let mut out = Vec::with_capacity(p.ct_kem_bytes());
    pack_bits(&u0.0, p.q_bits, &mut out);
    pack_bits(&drop(&u1.0, p.nu_u1), p.q_bits - p.nu_u1, &mut out);
    pack_bits(&drop(&u2.0, p.nu_u2), p.q_bits - p.nu_u2, &mut out);
    pack_bits(
        &drop(&v.0[..KEM_MSG_BITS], p.nu_v),
        p.q_bits - p.nu_v,
        &mut out,
    );
    debug_assert_eq!(out.len(), p.ct_kem_bytes());
    out
}

/// A ciphertext whose KEM part is made with coins of the sender's choosing instead of the
/// coins derived from the seed. An honest sender never does this; decryption must reject it.
pub fn encrypt_with_foreign_coins(
    ring: &RingCtx,
    mpk: &Mpk,
    id: &[u8],
    msg: &[u8],
    aad: &[u8],
    seed: [u8; 32],
    coins: &[u8; 64],
) -> Ciphertext {
    let (key, _derived) = fo_expand(&mpk.digest, id, &seed);
    let h_id = ring.expand_h_id(id);
    let kem_bytes = kem_encrypt(ring, mpk, &h_id, &seed, coins);
    let ad = aead_context(&mpk.digest, id, &kem_bytes, aad);
    let body = body::seal(&key, &ad, msg).expect("seal");
    Ciphertext { kem_bytes, body }
}

/// `Enc(mpk, id, msg)`: offline, from `mpk` and the identity string alone. The KEM seed is
/// drawn here from the operating system.
pub fn encrypt(ring: &RingCtx, mpk: &Mpk, id: &[u8], msg: &[u8], aad: &[u8]) -> Ciphertext {
    let mut seed = Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut *seed).expect("operating system randomness");
    encrypt_with_seed(ring, mpk, id, msg, aad, *seed)
}

/// [`encrypt`] with a caller-supplied KEM seed, for test vectors and deterministic tests.
///
/// The seed must be uniform, secret and used once. The body key depends only on
/// `(mpk, id, seed)` and the body cipher runs with a fixed nonce, so two messages to one
/// identity under one seed share a keystream.
pub fn encrypt_with_seed(
    ring: &RingCtx,
    mpk: &Mpk,
    id: &[u8],
    msg: &[u8],
    aad: &[u8],
    seed: [u8; 32],
) -> Ciphertext {
    let seed = Zeroizing::new(seed);
    let (key, coins) = fo_expand(&mpk.digest, id, &seed);
    let h_id = ring.expand_h_id(id);
    let kem_bytes = kem_encrypt(ring, mpk, &h_id, &seed, &coins);
    let ad = aead_context(&mpk.digest, id, &kem_bytes, aad);
    let body = body::seal(&key, &ad, msg).expect("seal");
    Ciphertext { kem_bytes, body }
}

fn unpack_kem(p: &C1Params, bytes: &[u8]) -> Option<(Vec<u64>, Vec<u64>, Vec<u64>, Vec<u64>)> {
    if bytes.len() != p.ct_kem_bytes() {
        return None;
    }
    let d = p.d;
    let w1 = p.q_bits - p.nu_u1;
    let w2 = p.q_bits - p.nu_u2;
    let wv = p.q_bits - p.nu_v;
    let l0 = (d * p.q_bits as usize).div_ceil(8);
    let l1 = (d * w1 as usize).div_ceil(8);
    let l2 = (d * w2 as usize).div_ceil(8);
    let u0 = unpack_bits(&bytes[..l0], d, p.q_bits, p.q)?;
    let u1 = unpack_bits(&bytes[l0..l0 + l1], d, w1, 1 << w1)?;
    let u2 = unpack_bits(&bytes[l0 + l1..l0 + l1 + l2], d, w2, 1 << w2)?;
    let v = unpack_bits(&bytes[l0 + l1 + l2..], KEM_MSG_BITS, wv, 1 << wv)?;
    // A dropped value must lift back below q.
    let ok = |x: &[u64], nu: u32| x.iter().all(|&c| (c << nu) < p.q);
    (ok(&u1, p.nu_u1) && ok(&u2, p.nu_u2) && ok(&v, p.nu_v)).then_some((u0, u1, u2, v))
}

/// Centred `v - (u0 z1 + u1 c0 + u2 z3)` on the first 256 coefficients.
pub fn kem_decaps_raw(ring: &RingCtx, key: &IdentityKey, kem_bytes: &[u8]) -> Option<Vec<i64>> {
    let p = &ring.params;
    let m = ring.m;
    let (u0, u1, u2, v) = unpack_kem(p, kem_bytes)?;
    let lift = |x: Vec<u64>, nu: u32| Poly(x.into_iter().map(|c| c << nu).collect());
    let u0 = ring.ntt(&Poly(u0));
    let u1 = ring.ntt(&lift(u1, p.nu_u1));
    let u2 = ring.ntt(&lift(u2, p.nu_u2));
    let sum = ring.ntt_add(
        &ring.ntt_add(
            &ring.ntt_mul(&u0, &ring.ntt(&key.z1)),
            &ring.ntt_mul(&u1, &ring.ntt(&key.c0)),
        ),
        &ring.ntt_mul(&u2, &ring.ntt(&key.z3)),
    );
    let dot = ring.inv_ntt(&sum);
    let bias = rounding_bias(ring, key);
    Some(
        (0..KEM_MSG_BITS)
            .map(|i| m.to_centered(m.add(m.sub(v[i] << p.nu_v, dot.0[i]), bias[i])))
            .collect(),
    )
}

/// The mean of the rounding terms in `v - dot`, to be added back, for the first `KEM_MSG_BITS`
/// coefficients, as residues modulo `q`.
///
/// A dropped coefficient is lifted to `round(c / 2^nu) * 2^nu`, so the error `lift - c` is
/// uniform on `(-2^(nu-1), 2^(nu-1)]` and has mean 1/2, not 0. `dot` multiplies these errors by
/// `c0` (for `u1`) and `z3` (for `u2`), so `v - dot` contains `-(1/2) * (1 * (c0 + z3))`, where
/// `1` is the all-ones polynomial: coefficient `i` is `(1/2) * (sum_{j <= i} y_j - sum_{j > i} y_j)`.
/// For honest key blocks this is a random walk and negligible. Malicious dealers can give `z3` a
/// sign pattern that makes it add up coherently, about `(d / 2) * ||z3||_inf`, which is larger
/// than the rest of the noise at `n = 2000`. The decryptor knows `c0` and `z3`, so it removes the
/// mean exactly; what remains is zero-mean with the variance the noise budget assumes.
pub(crate) fn rounding_bias(ring: &RingCtx, key: &IdentityKey) -> Vec<u64> {
    let p = &ring.params;
    let m = ring.m;
    let mut y = vec![0i128; p.d];
    if p.nu_u1 > 0 {
        for (acc, &c) in y.iter_mut().zip(&key.c0.0) {
            *acc += m.to_centered(c) as i128;
        }
    }
    if p.nu_u2 > 0 {
        for (acc, &c) in y.iter_mut().zip(&key.z3.0) {
            *acc += m.to_centered(c) as i128;
        }
    }
    let total: i128 = y.iter().sum();
    let mut prefix = 0i128;
    (0..KEM_MSG_BITS)
        .map(|i| {
            prefix += y[i];
            // (1/2) * (prefix - (total - prefix)), rounded down; the rounding is below 1.
            (2 * prefix - total).div_euclid(2).rem_euclid(p.q as i128) as u64
        })
        .collect()
}

/// `Dec`: KeyValid, decode, FO re-encryption check, key-committing AEAD. `fo_check` is false
/// only in the mutation test of the re-encryption check.
#[allow(clippy::too_many_arguments)]
pub fn decrypt_with(
    ring: &RingCtx,
    mpk: &Mpk,
    bounds: &KeyBounds,
    id: &[u8],
    key: &IdentityKey,
    ct: &Ciphertext,
    aad: &[u8],
    fo_check: bool,
) -> Result<Vec<u8>, C1Error> {
    key_valid(ring, mpk, bounds, id, key)?;
    let raw = kem_decaps_raw(ring, key, &ct.kem_bytes).ok_or(C1Error::MalformedCiphertext)?;
    let quarter_q = (ring.params.q >> 2) as i64;
    let mut seed = Zeroizing::new([0u8; 32]);
    for (i, &c) in raw.iter().enumerate() {
        let bit = (c.abs() > quarter_q) as u8;
        seed[i >> 3] |= bit << (i & 7);
    }
    let (aead_key, coins) = fo_expand(&mpk.digest, id, &seed);
    if fo_check {
        let h_id = ring.expand_h_id(id);
        let expected = kem_encrypt(ring, mpk, &h_id, &seed, &coins);
        if !bool::from(expected.ct_eq(&ct.kem_bytes)) {
            return Err(C1Error::FoReencryptionMismatch);
        }
    }
    let ad = aead_context(&mpk.digest, id, &ct.kem_bytes, aad);
    body::open(&aead_key, &ad, &ct.body).map_err(C1Error::AeadOpenFailed)
}

pub fn decrypt(
    ring: &RingCtx,
    mpk: &Mpk,
    bounds: &KeyBounds,
    id: &[u8],
    key: &IdentityKey,
    ct: &Ciphertext,
    aad: &[u8],
) -> Result<Vec<u8>, C1Error> {
    decrypt_with(ring, mpk, bounds, id, key, ct, aad, true)
}

/// What a holder of the trapdoor `(s', s)` with `b = beta - (a s + s')` can do alone: sample a
/// perturbation and output a key for any identity. Any `f + 1` validators who pool their
/// long-term shares hold this trapdoor (theorem.md §3).
pub fn extract_with_trapdoor(
    ring: &RingCtx,
    mpk: &Mpk,
    s: &Poly,
    id: &[u8],
    rng: &mut ShakeRng,
) -> IdentityKey {
    let p = &ring.params;
    let p_sampler = GaussianSampler::new(p.sigma_p_deal);
    let pp_sampler = GaussianSampler::new(p.sigma_p_prime_deal);
    let p0 = p_sampler.sample_poly(ring.m, ring.d, rng);
    let p1 = p_sampler.sample_poly(ring.m, ring.d, rng);
    let p3 = pp_sampler.sample_poly(ring.m, ring.d, rng);
    let h_id = ring.expand_h_id(id);
    let w = ring.add(
        &p0,
        &ring.add(&ring.mul(&mpk.a, &p1), &ring.mul(&h_id, &p3)),
    );
    let (c0, _c1) = ring.decomp(&ring.sub(&mpk.t, &w));
    let z1 = ring.add(&p1, &ring.mul(&ring.ntt(s), &c0));
    IdentityKey::complete(ring, mpk, &h_id, z1, c0, p3)
}
