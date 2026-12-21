//! Encryption to a slot: an LPR-style KEM made deterministic and re-checkable
//! (Fujisaki-Okamoto with explicit rejection), and a key-committing AEAD.
//! Decryption happens only once the slot key is public.
use crate::field::{Xof, add, center, mul, sub};
use crate::params::{DV, ETA, K, N, NOISE_CAP, Q, Q_BITS};
use crate::pool::PublicKey;
use crate::ring::{
    PolyVec, cbd_poly, cbd_vec, flat, inner_hat, intt, intt_vec, mat_t_vec, mat_vec, norm2,
    ntt_vec, pack_bits, packed_len, poly_sub, vec_add,
};
use pqtr_core::{Slot, body, keccak};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ciphertext {
    pub slot: Slot,
    pub u: PolyVec,
    /// DV bits per coefficient.
    pub v: [u8; N],
    pub body: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecError {
    WrongSlot,
    Malformed,
    /// The ciphertext is not the encryption of the message it decodes to.
    Reencryption,
    Body(body::Error),
}

impl Ciphertext {
    pub fn wire_len(&self) -> usize {
        Slot::LEN + packed_len(K * N, Q_BITS) + packed_len(N, DV) + self.body.len()
    }
}

fn compress(x: u32) -> u8 {
    ((((x as u64) << DV) + Q as u64 / 2) / Q as u64 & ((1 << DV) - 1)) as u8
}

fn decompress(c: u8) -> u32 {
    ((c as u64 * Q as u64 + (1 << (DV - 1))) >> DV) as u32
}

/// The deterministic KEM encryption of the 256-bit seed m.
fn encapsulate(pk: &PublicKey, m: &[u8; 32]) -> ([u8; 32], PolyVec, [u8; N]) {
    let mut g = Xof::new(&[b"pqtr/tske/v1/G", m, &pk.digest]);
    let key: [u8; 32] = g.bytes();
    let r = ntt_vec(&cbd_vec(&mut g, ETA));
    let e1 = cbd_vec(&mut g, ETA);
    let e2 = cbd_poly(&mut g, ETA);
    let u = vec_add(&intt_vec(&mat_t_vec(&pk.matrix(), &r)), &e1);
    let mut tr = inner_hat(&pk.t, &r);
    intt(&mut tr);
    let half = Q.div_ceil(2);
    let v = std::array::from_fn(|i| {
        let bit = (m[i / 8] >> (i % 8) & 1) as u32;
        compress(add(add(tr[i], e2[i]), mul(bit, half)))
    });
    (key, u, v)
}

fn aad(slot: &Slot, u: &PolyVec, v: &[u8; N], ad: &[u8]) -> [u8; 32] {
    let mut packed = vec![];
    pack_bits(flat(u), Q_BITS, &mut packed);
    keccak(&[
        b"pqtr/tske/v1/aad",
        &slot.encode(),
        &packed,
        v,
        &(ad.len() as u64).to_le_bytes(),
        ad,
    ])
}

/// Encrypt with caller-supplied entropy. `ad` is authenticated, not sent.
pub fn encrypt_with(pk: &PublicKey, msg: &[u8], ad: &[u8], entropy: &[u8; 32]) -> Ciphertext {
    let m: [u8; 32] = Xof::new(&[b"pqtr/tske/v1/m", entropy]).bytes();
    let (key, u, v) = encapsulate(pk, &m);
    let body = body::seal(&key, &aad(&pk.slot, &u, &v, ad), msg)
        .expect("message within the AEAD length limit");
    Ciphertext {
        slot: pk.slot,
        u,
        v,
        body,
    }
}

pub fn encrypt(pk: &PublicKey, msg: &[u8], ad: &[u8]) -> Ciphertext {
    let mut entropy = [0u8; 32];
    getrandom::fill(&mut entropy).expect("operating system randomness");
    encrypt_with(pk, msg, ad, &entropy)
}

/// `s` is the released slot key in the coefficient domain.
pub fn decrypt(
    pk: &PublicKey,
    s: &PolyVec,
    ct: &Ciphertext,
    ad: &[u8],
) -> Result<Vec<u8>, DecError> {
    if ct.slot != pk.slot {
        return Err(DecError::WrongSlot);
    }
    if flat(&ct.u).any(|x| x >= Q) || ct.v.iter().any(|&c| c >= 1 << DV) {
        return Err(DecError::Malformed);
    }
    let mut su = inner_hat(&ntt_vec(s), &ntt_vec(&ct.u));
    intt(&mut su);
    let mut m = [0u8; 32];
    for i in 0..N {
        let w = center(sub(decompress(ct.v[i]), su[i]));
        if w.unsigned_abs() > Q / 4 {
            m[i / 8] |= 1 << (i % 8);
        }
    }
    let (key, u, v) = encapsulate(pk, &m);
    if u != ct.u || v != ct.v {
        return Err(DecError::Reencryption);
    }
    body::open(&key, &aad(&ct.slot, &ct.u, &ct.v, ad), &ct.body).map_err(DecError::Body)
}

/// The error e = t - A s of a candidate key, in the coefficient domain.
pub fn key_error(pk: &PublicKey, s: &PolyVec) -> PolyVec {
    let as_hat = mat_vec(&pk.matrix(), &ntt_vec(s));
    let mut e: PolyVec = std::array::from_fn(|i| poly_sub(&pk.t[i], &as_hat[i]));
    e.iter_mut().for_each(intt);
    e
}

/// ||(s, t - A s)||^2.
pub fn key_norm2(pk: &PublicKey, s: &PolyVec) -> u64 {
    norm2(flat(s)) + norm2(flat(&key_error(pk, s)))
}

/// The key is short enough that honest ciphertexts decrypt.
pub fn key_valid(pk: &PublicKey, s: &PolyVec) -> bool {
    key_norm2(pk, s) as f64 <= NOISE_CAP * NOISE_CAP
}
