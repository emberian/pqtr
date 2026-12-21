//! C1 Threshold Identity-Based Release core operations:
//! offline FO/BCHK+-consistent `encrypt`, pre-finality `pre_share` + `Prevote` commitment,
//! one-message releaser-oblivious `release_share`, zero-leakage `verify_parity`,
//! joint punctured Reed-Solomon `combine` (with exact first-block recovery under `nu_b > 0`),
//! and `decrypt`.

use crate::dkg::{
    MasterPubKey, PerturbationSlotState, ValidatorSecretKey, VerificationShare,
};
use crate::gauss::{GaussianSampler, ShakeRng};
use crate::pack::{pack_ct_kem, pack_poly_vec, unpack_ct_kem, unpack_poly_vec};
use crate::params::{C1Params, RING_DEG};
use crate::ring::{NttMat, Poly, PolyVec, RingCtx};
use crate::shamir::{RsDecodeError, ShamirCtx};
use pqtr_core::{Hash, body, keccak, shake256};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum C1Error {
    SlotAlreadyUsedOrBurned,
    SlotIdentityMismatch,
    InsufficientShares { have: usize, need: usize },
    RsDecodeFailed(RsDecodeError),
    InvalidIdentityKeyEquation,
    IdentityKeyNormExceeded,
    FirstBlockBitdropMismatch,
    MalformedCiphertext,
    FoReencryptionMismatch,
    AeadOpenFailed(body::Error),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ciphertext {
    /// Bit-packed `(u_0, u_1, u_2, v)` of exact byte length `params.ct_kem_bytes()`.
    pub kem_bytes: Vec<u8>,
    /// Key-committing `ChaCha20-Poly1305` sealed payload (`48 B + msg.len()`).
    pub body: Vec<u8>,
}

impl Ciphertext {
    pub fn byte_len(&self) -> usize {
        self.kem_bytes.len() + self.body.len()
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.byte_len());
        out.extend_from_slice(&self.kem_bytes);
        out.extend_from_slice(&self.body);
        out
    }

    pub fn from_bytes(params: C1Params, raw: &[u8]) -> Option<Self> {
        let kem_len = params.ct_kem_bytes();
        if raw.len() < kem_len + body::OVERHEAD {
            return None;
        }
        Some(Self {
            kem_bytes: raw[..kem_len].to_vec(),
            body: raw[kem_len..].to_vec(),
        })
    }
}

/// Extracted short preimage `bar_z = (z_{full,0}, z_1, c_0, z_3) in R^{4k}` satisfying
/// `F_id * bar_z == t_pub (mod q)` and `||bar_z||_2 <= B_z`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdentityKey {
    pub z_full_0: PolyVec,
    pub z1: PolyVec,
    pub c0: PolyVec,
    pub z3: PolyVec,
}

impl Zeroize for IdentityKey {
    fn zeroize(&mut self) {
        self.z_full_0.zeroize();
        self.z1.zeroize();
        self.c0.zeroize();
        self.z3.zeroize();
    }
}

impl Drop for IdentityKey {
    fn drop(&mut self) {
        self.zeroize();
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PreShare {
    pub pi: u64,
    pub bh: Hash,
    pub id: Vec<u8>,
    pub party: usize,
    pub omega: PolyVec,
}

impl PreShare {
    pub fn to_wire_omega_bytes(&self, params: C1Params) -> Vec<u8> {
        let mut out = Vec::with_capacity(params.pre_share_bytes());
        pack_poly_vec(&self.omega, params.q_bits, &mut out);
        debug_assert_eq!(out.len(), params.pre_share_bytes());
        out
    }

    pub fn from_wire_omega_bytes(
        params: C1Params,
        pi: u64,
        bh: Hash,
        id: Vec<u8>,
        party: usize,
        bytes: &[u8],
    ) -> Option<Self> {
        if bytes.len() != params.pre_share_bytes() {
            return None;
        }
        let omega = unpack_poly_vec(bytes, params.k, params.q_bits, params.q)?;
        Some(Self {
            pi,
            bh,
            id,
            party,
            omega,
        })
    }

    /// 32-byte `Prevote` hash commitment `H_cmt(pi, bh, id, party, omega)` for `C1-Commit`.
    pub fn prevote_commitment(&self, params: C1Params) -> Hash {
        let pi_b = self.pi.to_le_bytes();
        let id_len = (self.id.len() as u64).to_le_bytes();
        let p_b = (self.party as u32).to_le_bytes();
        let omega_b = self.to_wire_omega_bytes(params);
        keccak(&[
            b"pqtr/c1/H_cmt",
            &pi_b,
            &self.bh,
            &id_len,
            &self.id,
            &p_b,
            &omega_b,
        ])
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelShare {
    pub pi: u64,
    pub bh: Hash,
    pub id: Vec<u8>,
    pub party: usize,
    pub z0: PolyVec,
    pub z1: PolyVec,
    pub z3: PolyVec,
}

impl RelShare {
    /// Full `3 * k * 256`-coefficient wire encoding supporting `VerParity`.
    pub fn to_wire_bytes(&self, params: C1Params) -> Vec<u8> {
        let mut flat = Vec::with_capacity(3 * params.dim());
        for p in self.z0.0.iter().chain(self.z1.0.iter()).chain(self.z3.0.iter()) {
            flat.extend_from_slice(&p.0);
        }
        let mut out = Vec::with_capacity(params.rel_share_bytes());
        crate::pack::pack_bits(&flat, params.q_bits, &mut out);
        debug_assert_eq!(out.len(), params.rel_share_bytes());
        out
    }

    /// Compact `2 * k * 256`-coefficient wire encoding `(z_1, z_3)` when `z_{full,0}` is
    /// recovered algebraically without `VerParity`.
    pub fn to_compact_wire_bytes(&self, params: C1Params) -> Vec<u8> {
        let mut flat = Vec::with_capacity(2 * params.dim());
        for p in self.z1.0.iter().chain(self.z3.0.iter()) {
            flat.extend_from_slice(&p.0);
        }
        let mut out = Vec::with_capacity(params.rel_compact_bytes());
        crate::pack::pack_bits(&flat, params.q_bits, &mut out);
        debug_assert_eq!(out.len(), params.rel_compact_bytes());
        out
    }
}

fn derive_fo_key_and_coins(
    mpk_digest: &Hash,
    id: &[u8],
    fo_seed: &[u8; 32],
) -> (Zeroizing<[u8; 32]>, Zeroizing<[u8; 64]>) {
    let id_len = (id.len() as u64).to_le_bytes();
    let mut out = Zeroizing::new([0u8; 96]);
    shake256(
        &[b"pqtr/c1/fo", mpk_digest, &id_len, id, fo_seed],
        &mut *out,
    );
    let mut aead_key = Zeroizing::new([0u8; 32]);
    let mut coins = Zeroizing::new([0u8; 64]);
    aead_key.copy_from_slice(&out[..32]);
    coins.copy_from_slice(&out[32..96]);
    (aead_key, coins)
}

fn derive_aead_context(mpk_digest: &Hash, id: &[u8], kem_bytes: &[u8], aad: &[u8]) -> Hash {
    let id_len = (id.len() as u64).to_le_bytes();
    let aad_len = (aad.len() as u64).to_le_bytes();
    keccak(&[
        b"pqtr/c1/aead-ad",
        mpk_digest,
        &id_len,
        id,
        kem_bytes,
        &aad_len,
        aad,
    ])
}

/// Deterministic ROHIBE KEM encryption of 256-bit `fo_seed` under `coins`.
fn encrypt_kem_deterministic(
    ring: &RingCtx,
    mpk: &MasterPubKey,
    id: &[u8],
    fo_seed: &[u8; 32],
    coins: &[u8; 64],
) -> Vec<u8> {
    let params = ring.params;
    let k = params.k;
    let hat_a = ring.expand_hat_a(&mpk.rho_a);
    let hat_b_ntt = mpk.expand_hat_b_lifted_ntt(ring);
    let h2_ntt = ring.expand_h2(id);
    let t_pub_ntt = ring.ntt_vec(&ring.expand_t_pub(&mpk.rho_t));

    let r_sampler = GaussianSampler::new(params.sigma_r);
    let mut rng = ShakeRng::from_parts(&[b"pqtr/c1/enc-coins", coins]);

    let r_vec = r_sampler.sample_vec(ring.m, k, &mut rng);
    let e0 = r_sampler.sample_vec(ring.m, k, &mut rng);
    let e1 = r_sampler.sample_vec(ring.m, k, &mut rng);
    let e2 = r_sampler.sample_vec(ring.m, k, &mut rng);
    let e_prime = r_sampler.sample_poly(ring.m, &mut rng);

    let r_ntt = ring.ntt_vec(&r_vec);
    let u0 = ring.vec_add(&ring.inv_ntt_vec(&ring.ntt_mat_transpose_vec_mul(&hat_a, &r_ntt)), &e0);
    let u1_full = ring.vec_add(
        &ring.inv_ntt_vec(&ring.ntt_mat_transpose_vec_mul(&hat_b_ntt, &r_ntt)),
        &e1,
    );
    let u2_full = ring.vec_add(
        &ring.inv_ntt_vec(&ring.ntt_mat_transpose_vec_mul(&h2_ntt, &r_ntt)),
        &e2,
    );
    let tr = ring.inv_ntt(&ring.ntt_vec_dot(&t_pub_ntt, &r_ntt));
    let mut v_full = ring.poly_add(&tr, &e_prime);

    // Encode 256-bit `fo_seed` using `floor(q / 2)` step
    let half_q = params.q >> 1;
    for bit_idx in 0..RING_DEG {
        let bit = ((fo_seed[bit_idx >> 3] >> (bit_idx & 7)) & 1) as u64;
        let mask = bit.wrapping_neg();
        v_full.0[bit_idx] = ring.m.add(v_full.0[bit_idx], half_q & mask);
    }

    let drop_vec = |v: &PolyVec, nu: u32| -> PolyVec {
        PolyVec(
            v.0.iter()
                .map(|p| {
                    let mut arr = [0u64; RING_DEG];
                    for i in 0..RING_DEG {
                        arr[i] = ring.m.bit_drop(p.0[i], nu);
                    }
                    Poly(arr)
                })
                .collect(),
        )
    };
    let u1_dropped = drop_vec(&u1_full, params.nu_u1);
    let u2_dropped = drop_vec(&u2_full, params.nu_u2);
    let mut v_dropped_arr = [0u64; RING_DEG];
    for i in 0..RING_DEG {
        v_dropped_arr[i] = ring.m.bit_drop(v_full.0[i], params.nu_v);
    }

    pack_ct_kem(params, &u0, &u1_dropped, &u2_dropped, &Poly(v_dropped_arr))
}

/// Offline registration-free encryption to an arbitrary byte identity `id` (`Enc(mpk, id, msg, aad)`).
/// Takes NO perturbation-pool index `pi` and NO committee knowledge.
pub fn encrypt(
    ring: &RingCtx,
    mpk: &MasterPubKey,
    id: &[u8],
    msg: &[u8],
    aad: &[u8],
    fo_seed: [u8; 32],
) -> Ciphertext {
    let mpk_digest = mpk.digest(ring.params);
    let fo_seed_z = Zeroizing::new(fo_seed);
    let (aead_key, coins) = derive_fo_key_and_coins(&mpk_digest, id, &fo_seed_z);
    let kem_bytes = encrypt_kem_deterministic(ring, mpk, id, &fo_seed_z, &coins);
    let ad_digest = derive_aead_context(&mpk_digest, id, &kem_bytes, aad);
    let sealed_body = body::seal(&aead_key, &ad_digest, msg).expect("AEAD seal succeeds");
    Ciphertext {
        kem_bytes,
        body: sealed_body,
    }
}

/// Public verification `KeyValid(mpk, id, bar_z)`:
/// 1. Exact modular preimage equation `z_{full,0} + hat_A z_1 + hat_B_{lift} c_0 + H_2(id) z_3 == t_pub (mod q)`;
/// 2. Euclidean shortness `||bar_z||_2 <= B_z` (`2 * B_z < q`).
pub fn key_valid(ring: &RingCtx, mpk: &MasterPubKey, id: &[u8], key: &IdentityKey) -> Result<(), C1Error> {
    let k = ring.params.k;
    if key.z_full_0.0.len() != k
        || key.z1.0.len() != k
        || key.c0.0.len() != k
        || key.z3.0.len() != k
    {
        return Err(C1Error::InvalidIdentityKeyEquation);
    }
    let hat_a = ring.expand_hat_a(&mpk.rho_a);
    let hat_b_ntt = mpk.expand_hat_b_lifted_ntt(ring);
    let h2_ntt = ring.expand_h2(id);
    let t_pub = ring.expand_t_pub(&mpk.rho_t);

    let z1_ntt = ring.ntt_vec(&key.z1);
    let c0_ntt = ring.ntt_vec(&key.c0);
    let z3_ntt = ring.ntt_vec(&key.z3);

    let az1 = ring.inv_ntt_vec(&ring.ntt_mat_vec_mul(&hat_a, &z1_ntt));
    let bc0 = ring.inv_ntt_vec(&ring.ntt_mat_vec_mul(&hat_b_ntt, &c0_ntt));
    let hz3 = ring.inv_ntt_vec(&ring.ntt_mat_vec_mul(&h2_ntt, &z3_ntt));

    let lhs = ring.vec_add(&ring.vec_add(&key.z_full_0, &az1), &ring.vec_add(&bc0, &hz3));
    if lhs != t_pub {
        return Err(C1Error::InvalidIdentityKeyEquation);
    }

    let norm = ring
        .norm_sq_vecs(&[&key.z_full_0, &key.z1, &key.c0, &key.z3])
        .sqrt();
    if norm > ring.params.b_z_max {
        return Err(C1Error::IdentityKeyNormExceeded);
    }
    Ok(())
}

/// Decrypt `ct` using extracted `IdentityKey` (`enforce_fo_check = true` normally;
/// overridable ONLY in mutation check `M-FO-Consistency`).
pub fn decrypt_with_options(
    ring: &RingCtx,
    mpk: &MasterPubKey,
    id: &[u8],
    key: &IdentityKey,
    ct: &Ciphertext,
    aad: &[u8],
    enforce_fo_check: bool,
) -> Result<Vec<u8>, C1Error> {
    key_valid(ring, mpk, id, key)?;
    let params = ring.params;
    let (u0, u1_drop, u2_drop, v_drop) =
        unpack_ct_kem(params, &ct.kem_bytes).ok_or(C1Error::MalformedCiphertext)?;

    let lift_vec = |v: &PolyVec, nu: u32| -> PolyVec {
        PolyVec(
            v.0.iter()
                .map(|p| {
                    let mut arr = [0u64; RING_DEG];
                    for i in 0..RING_DEG {
                        arr[i] = ring.m.bit_lift(p.0[i], nu);
                    }
                    Poly(arr)
                })
                .collect(),
        )
    };
    let u1_lift = lift_vec(&u1_drop, params.nu_u1);
    let u2_lift = lift_vec(&u2_drop, params.nu_u2);
    let mut v_lift = [0u64; RING_DEG];
    for i in 0..RING_DEG {
        v_lift[i] = ring.m.bit_lift(v_drop.0[i], params.nu_v);
    }

    let u0_ntt = ring.ntt_vec(&u0);
    let u1_ntt = ring.ntt_vec(&u1_lift);
    let u2_ntt = ring.ntt_vec(&u2_lift);
    let z1_ntt = ring.ntt_vec(&key.z1);
    let c0_ntt = ring.ntt_vec(&key.c0);
    let z3_ntt = ring.ntt_vec(&key.z3);

    let dot0 = ring.ntt_vec_dot(&u0_ntt, &z1_ntt);
    let dot1 = ring.ntt_vec_dot(&u1_ntt, &c0_ntt);
    let dot2 = ring.ntt_vec_dot(&u2_ntt, &z3_ntt);
    let dot_sum = ring.inv_ntt(&ring.ntt_add(&ring.ntt_add(&dot0, &dot1), &dot2));
    let d_raw = ring.poly_sub(&Poly(v_lift), &dot_sum);

    // Branchless threshold decoding around `q / 4`: `|centered(d_raw)| > q / 4 => bit = 1`
    let quarter_q = (params.q >> 2) as i64;
    let mut fo_seed_prime = Zeroizing::new([0u8; 32]);
    for i in 0..RING_DEG {
        let centered = ring.m.to_centered(d_raw.0[i]);
        let abs_val = centered.unsigned_abs() as i64;
        let bit = (abs_val > quarter_q) as u8;
        fo_seed_prime[i >> 3] |= bit << (i & 7);
    }

    let mpk_digest = mpk.digest(params);
    let (aead_key, coins) = derive_fo_key_and_coins(&mpk_digest, id, &fo_seed_prime);
    if enforce_fo_check {
        let expected_kem = encrypt_kem_deterministic(ring, mpk, id, &fo_seed_prime, &coins);
        if !bool::from(expected_kem.ct_eq(&ct.kem_bytes)) {
            return Err(C1Error::FoReencryptionMismatch);
        }
    }
    let ad_digest = derive_aead_context(&mpk_digest, id, &ct.kem_bytes, aad);
    body::open(&aead_key, &ad_digest, &ct.body).map_err(C1Error::AeadOpenFailed)
}

pub fn decrypt(
    ring: &RingCtx,
    mpk: &MasterPubKey,
    id: &[u8],
    key: &IdentityKey,
    ct: &Ciphertext,
    aad: &[u8],
) -> Result<Vec<u8>, C1Error> {
    decrypt_with_options(ring, mpk, id, key, ct, aad, true)
}

/// Compute Plover gadget decomposition `(c_0, c_1) = Decomp_beta(t_pub - w_id)` in `R_q^k x R_q^k`.
pub fn decompose_syndrome_target(ring: &RingCtx, mpk: &MasterPubKey, w_id: &PolyVec) -> (PolyVec, PolyVec) {
    let t_pub = ring.expand_t_pub(&mpk.rho_t);
    let diff = ring.vec_sub(&t_pub, w_id);
    let beta_bits = ring.params.beta_bits;
    let mut c0 = Vec::with_capacity(ring.params.k);
    let mut c1 = Vec::with_capacity(ring.params.k);
    for p in &diff.0 {
        let mut a0 = [0u64; RING_DEG];
        let mut a1 = [0u64; RING_DEG];
        for i in 0..RING_DEG {
            let (q0, r1) = ring.m.decomp_beta(p.0[i], beta_bits);
            a0[i] = ring.m.from_centered(q0);
            a1[i] = ring.m.from_centered(r1);
        }
        c0.push(Poly(a0));
        c1.push(Poly(a1));
    }
    (PolyVec(c0), PolyVec(c1))
}

/// Produce pre-finality syndrome share using pre-expanded `(hat_A, H_2(id))`.
#[allow(clippy::too_many_arguments)]
pub fn pre_share_prepared(
    ring: &RingCtx,
    hat_a: &NttMat,
    h2_ntt: &NttMat,
    party: usize,
    pi: u64,
    slot_state: &mut PerturbationSlotState,
    bh: Hash,
    id: &[u8],
) -> Result<PreShare, C1Error> {
    let triple = match slot_state {
        PerturbationSlotState::ConsumedOrBurned => return Err(C1Error::SlotAlreadyUsedOrBurned),
        PerturbationSlotState::Locked {
            bh: prev_bh,
            id: prev_id,
            data,
        } => {
            if *prev_bh != bh || prev_id.as_slice() != id {
                return Err(C1Error::SlotIdentityMismatch);
            }
            data.evaluate_for_id(ring, id)
        }
        PerturbationSlotState::Unused(_) => {
            let old = std::mem::replace(slot_state, PerturbationSlotState::ConsumedOrBurned);
            let PerturbationSlotState::Unused(data) = old else {
                unreachable!();
            };
            let ev = data.evaluate_for_id(ring, id);
            *slot_state = PerturbationSlotState::Locked {
                bh,
                id: id.to_vec(),
                data,
            };
            ev
        }
    };

    let p1_ntt = ring.ntt_vec(&triple.p1);
    let p3_ntt = ring.ntt_vec(&triple.p3);
    let ap1 = ring.inv_ntt_vec(&ring.ntt_mat_vec_mul(hat_a, &p1_ntt));
    let hp3 = ring.inv_ntt_vec(&ring.ntt_mat_vec_mul(h2_ntt, &p3_ntt));
    let omega = ring.vec_add(&triple.p0, &ring.vec_add(&ap1, &hp3));

    Ok(PreShare {
        pi,
        bh,
        id: id.to_vec(),
        party,
        omega,
    })
}

/// Produce pre-finality syndrome share `omega_i = [p_0]_i + hat_A [p_1]_i + H_2(id) [p_3]_i`,
/// locking `slot_state` to `(bh, id)` and refusing reuse on any different `(bh', id')`.
pub fn pre_share(
    ring: &RingCtx,
    mpk: &MasterPubKey,
    party: usize,
    pi: u64,
    slot_state: &mut PerturbationSlotState,
    bh: Hash,
    id: &[u8],
) -> Result<PreShare, C1Error> {
    let hat_a = ring.expand_hat_a(&mpk.rho_a);
    let h2_ntt = ring.expand_h2(id);
    pre_share_prepared(ring, &hat_a, &h2_ntt, party, pi, slot_state, bh, id)
}

/// Reconstruct pre-finality syndrome `w_id` from `>= threshold` `PreShare`s via joint RS decoding.
pub fn combine_pre_shares(
    ring: &RingCtx,
    n_parties: usize,
    threshold: usize,
    shares: &[PreShare],
) -> Result<PolyVec, C1Error> {
    if shares.len() < threshold {
        return Err(C1Error::InsufficientShares {
            have: shares.len(),
            need: threshold,
        });
    }
    let shamir = ShamirCtx::new(ring.params, n_parties, threshold);
    let parties: Vec<usize> = shares.iter().map(|s| s.party).collect();
    let flat_rows: Vec<Vec<u64>> = shares
        .iter()
        .map(|s| {
            let mut row = Vec::with_capacity(ring.params.dim());
            for p in &s.omega.0 {
                row.extend_from_slice(&p.0);
            }
            row
        })
        .collect();
    let refs: Vec<&[u64]> = flat_rows.iter().map(|r| r.as_slice()).collect();
    let decoded = shamir
        .decode_joint_rs(&parties, &refs)
        .map_err(C1Error::RsDecodeFailed)?;
    let polys = decoded
        .chunks_exact(RING_DEG)
        .map(|c| {
            let mut arr = [0u64; RING_DEG];
            arr.copy_from_slice(c);
            Poly(arr)
        })
        .collect();
    Ok(PolyVec(polys))
}

/// One-message releaser-oblivious post-finality release (`Rel`), immediately consuming
/// and zeroizing `slot_state` so `pi` can never be reused.
#[allow(clippy::too_many_arguments)]
pub fn release_share(
    ring: &RingCtx,
    mpk: &MasterPubKey,
    sk: &ValidatorSecretKey,
    pi: u64,
    slot_state: &mut PerturbationSlotState,
    bh: Hash,
    id: &[u8],
    w_id: &PolyVec,
) -> Result<RelShare, C1Error> {
    let triple = match slot_state {
        PerturbationSlotState::ConsumedOrBurned => return Err(C1Error::SlotAlreadyUsedOrBurned),
        PerturbationSlotState::Locked {
            bh: prev_bh,
            id: prev_id,
            data,
        } => {
            if *prev_bh != bh || prev_id.as_slice() != id {
                return Err(C1Error::SlotIdentityMismatch);
            }
            let ev = data.evaluate_for_id(ring, id);
            slot_state.burn_and_zeroize();
            ev
        }
        PerturbationSlotState::Unused(_) => {
            // Validator missed `Pre` phase in this view; still permitted to release once upon
            // seeing finality certificate, immediately zeroizing its perturbation share.
            let old = std::mem::replace(slot_state, PerturbationSlotState::ConsumedOrBurned);
            let PerturbationSlotState::Unused(mut data) = old else {
                unreachable!();
            };
            let ev = data.evaluate_for_id(ring, id);
            data.zeroize();
            ev
        }
    };

    let (c0, _c1) = decompose_syndrome_target(ring, mpk, w_id);
    let c0_ntt = ring.ntt_vec(&c0);
    let s_prime_c0 = ring.inv_ntt_vec(&ring.ntt_mat_vec_mul(&sk.s_prime_ntt, &c0_ntt));
    let s_c0 = ring.inv_ntt_vec(&ring.ntt_mat_vec_mul(&sk.s_ntt, &c0_ntt));

    let z0 = ring.vec_add(&triple.p0, &s_prime_c0);
    let z1 = ring.vec_add(&triple.p1, &s_c0);
    let z3 = triple.p3;

    Ok(RelShare {
        pi,
        bh,
        id: id.to_vec(),
        party: sk.party,
        z0,
        z1,
        z3,
    })
}

/// Pre-expanded public matrices `(hat_A, H_2(id))` so verifying `m` shares on one block
/// expands `hat_A` and `H_2(id)` once instead of `m` times.
pub fn verify_parity_prepared(
    ring: &RingCtx,
    hat_a: &NttMat,
    h2_ntt: &NttMat,
    c0_ntt: &crate::ring::NttVec,
    vk: &VerificationShare,
    omega_i: &PolyVec,
    rel: &RelShare,
) -> bool {
    if vk.party != rel.party {
        return false;
    }
    let z1_ntt = ring.ntt_vec(&rel.z1);
    let z3_ntt = ring.ntt_vec(&rel.z3);
    let az1 = ring.inv_ntt_vec(&ring.ntt_mat_vec_mul(hat_a, &z1_ntt));
    let hz3 = ring.inv_ntt_vec(&ring.ntt_mat_vec_mul(h2_ntt, &z3_ntt));
    let lhs = ring.vec_add(&rel.z0, &ring.vec_add(&az1, &hz3));

    let vk_c0 = ring.inv_ntt_vec(&ring.ntt_mat_vec_mul(&vk.vk_ntt, c0_ntt));
    let rhs = ring.vec_add(omega_i, &vk_c0);

    lhs == rhs
}

/// Zero-leakage algebraic parity check `VerParity`:
/// `z_{0,i} + hat_A z_{1,i} + H_2(id) z_{3,i} == omega_i + vk_i * c_0 (mod q)`.
pub fn verify_parity(
    ring: &RingCtx,
    mpk: &MasterPubKey,
    vk: &VerificationShare,
    omega_i: &PolyVec,
    w_id: &PolyVec,
    rel: &RelShare,
) -> bool {
    let hat_a = ring.expand_hat_a(&mpk.rho_a);
    let h2_ntt = ring.expand_h2(&rel.id);
    let (c0, _c1) = decompose_syndrome_target(ring, mpk, w_id);
    let c0_ntt = ring.ntt_vec(&c0);
    verify_parity_prepared(ring, &hat_a, &h2_ntt, &c0_ntt, vk, omega_i, rel)
}

/// Robustly combine `>= threshold` candidate `RelShare`s into a verified `IdentityKey`:
/// 1. When `(vks, pre_shares)` are supplied (`enable_parity_filter = true`), filters out
///    parity-failing shares as erasures (`VerParity`);
/// 2. Runs joint punctured Berlekamp-Welch Reed-Solomon decoding across all `3 * k * 256` coordinates;
/// 3. Algebraically recovers `z_{full,0} = t_pub - hat_A z_1 - hat_B_{lift} c_0 - H_2(id) z_3 (mod q)`
///    so `F_id * bar_z == t_pub (mod q)` holds identically even with `nu_b > 0` bit-dropping,
///    and verifies consistency between `z_{full,0}` and `z_0 + c_1` up to `2^(nu_b - 1) ||c_0||_1`;
/// 4. Enforces `key_valid(mpk, id, bar_z)` (`F_id * bar_z == t_pub` and `||bar_z||_2 <= B_z`).
#[allow(clippy::too_many_arguments)]
pub fn combine_release_shares(
    ring: &RingCtx,
    mpk: &MasterPubKey,
    n_parties: usize,
    threshold: usize,
    id: &[u8],
    w_id: &PolyVec,
    rel_shares: &[RelShare],
    parity_ctx: Option<(&[VerificationShare], &[PreShare])>,
) -> Result<(IdentityKey, PolyVec), C1Error> {
    let hat_a = ring.expand_hat_a(&mpk.rho_a);
    let h2_ntt = ring.expand_h2(id);
    let (c0, c1) = decompose_syndrome_target(ring, mpk, w_id);
    let c0_ntt = ring.ntt_vec(&c0);

    let filtered: Vec<&RelShare> = if let Some((vks, pres)) = parity_ctx {
        // Index `vks` and `pres` by `party` in `O(n)` instead of `O(n^2)` linear scans!
        let mut vk_by_party = vec![None; n_parties];
        for v in vks {
            if v.party < n_parties {
                vk_by_party[v.party] = Some(v);
            }
        }
        let mut pre_by_party = vec![None; n_parties];
        for p in pres {
            if p.party < n_parties {
                pre_by_party[p.party] = Some(p);
            }
        }
        rel_shares
            .iter()
            .filter(|rs| {
                if rs.party >= n_parties {
                    return false;
                }
                let (Some(vk), Some(ps)) = (vk_by_party[rs.party], pre_by_party[rs.party]) else {
                    return false;
                };
                verify_parity_prepared(ring, &hat_a, &h2_ntt, &c0_ntt, vk, &ps.omega, rs)
            })
            .collect()
    } else {
        rel_shares.iter().collect()
    };

    if filtered.len() < threshold {
        return Err(C1Error::InsufficientShares {
            have: filtered.len(),
            need: threshold,
        });
    }

    let shamir = ShamirCtx::new(ring.params, n_parties, threshold);
    let parties: Vec<usize> = filtered.iter().map(|s| s.party).collect();
    let vec_dim = ring.params.dim();
    let flat_rows: Vec<Vec<u64>> = filtered
        .iter()
        .map(|s| {
            let mut row = Vec::with_capacity(3 * vec_dim);
            for p in s.z0.0.iter().chain(s.z1.0.iter()).chain(s.z3.0.iter()) {
                row.extend_from_slice(&p.0);
            }
            row
        })
        .collect();
    let refs: Vec<&[u64]> = flat_rows.iter().map(|r| r.as_slice()).collect();
    let decoded = shamir
        .decode_joint_rs(&parties, &refs)
        .map_err(C1Error::RsDecodeFailed)?;

    let parse_vec = |slice: &[u64]| -> PolyVec {
        PolyVec(
            slice
                .chunks_exact(RING_DEG)
                .map(|c| {
                    let mut arr = [0u64; RING_DEG];
                    arr.copy_from_slice(c);
                    Poly(arr)
                })
                .collect(),
        )
    };
    let z0_raw = parse_vec(&decoded[..vec_dim]);
    let z1 = parse_vec(&decoded[vec_dim..2 * vec_dim]);
    let z3 = parse_vec(&decoded[2 * vec_dim..]);

    // Exact algebraic recovery of `z_{full,0}` (`definitions_and_games.md` §2.7)
    let hat_b_ntt = mpk.expand_hat_b_lifted_ntt(ring);
    let t_pub = ring.expand_t_pub(&mpk.rho_t);

    let az1 = ring.inv_ntt_vec(&ring.ntt_mat_vec_mul(&hat_a, &ring.ntt_vec(&z1)));
    let bc0 = ring.inv_ntt_vec(&ring.ntt_mat_vec_mul(&hat_b_ntt, &c0_ntt));
    let hz3 = ring.inv_ntt_vec(&ring.ntt_mat_vec_mul(&h2_ntt, &ring.ntt_vec(&z3)));
    let z_full_0 = ring.vec_sub(&t_pub, &ring.vec_add(&az1, &ring.vec_add(&bc0, &hz3)));

    // Check `||z_{full,0} - (z0_raw + c1)||_infty <= 2^(nu_b - 1) * ||c_0||_1`
    let z0_plus_c1 = ring.vec_add(&z0_raw, &c1);
    let delta_z0 = ring.vec_sub(&z_full_0, &z0_plus_c1);
    let c0_l1: i128 = c0
        .0
        .iter()
        .flat_map(|p| p.0.iter())
        .map(|&v| ring.m.to_centered(v).unsigned_abs() as i128)
        .sum();
    let max_bitdrop_err: i128 = if ring.params.nu_b == 0 {
        0
    } else {
        (1i128 << (ring.params.nu_b - 1)) * c0_l1
    };
    for p in &delta_z0.0 {
        for &coeff in &p.0 {
            let err = ring.m.to_centered(coeff).unsigned_abs() as i128;
            if err > max_bitdrop_err {
                return Err(C1Error::FirstBlockBitdropMismatch);
            }
        }
    }

    let key = IdentityKey {
        z_full_0,
        z1,
        c0,
        z3,
    };
    key_valid(ring, mpk, id, &key)?;
    Ok((key, z0_raw))
}
