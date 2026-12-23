//! Encryption to a slot: an LPR-style KEM made deterministic and re-checkable
//! (Fujisaki-Okamoto with explicit rejection), and a key-committing AEAD.
//! Decryption happens only once the slot key is public.
use crate::field::{Xof, add, center, mul, sub};
use crate::params::{DV, ETA, N, NOISE_CAP, Q, Q_BITS};
use crate::pool::PublicKey;
use crate::ring::{
    Poly, PolyVec, cbd_poly, cbd_vec_rank, flat, inner_hat, intt, intt_vec, mat_t_vec, mat_vec,
    norm2, ntt_vec, pack_bits, packed_len, vec_add, vec_sub,
};
use pqtr_core::{Slot, body, keccak};
use zeroize::Zeroize;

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
        Slot::LEN + packed_len(self.u.len() * N, Q_BITS) + packed_len(N, DV) + self.body.len()
    }
}

/// round(x * 2^DV / q) mod 2^DV. The quotient comes from one multiplication
/// by floor(2^64 / q), which is at most one short for an operand this
/// small: x is a coefficient that depends on the message, and a division
/// instruction takes a time that depends on its operand.
fn compress(x: u32) -> u8 {
    const M: u64 = u64::MAX / Q as u64;
    let y = ((x as u64) << DV) + Q as u64 / 2;
    let quot = ((y as u128 * M as u128) >> 64) as u64;
    let quot = quot + (y - quot * Q as u64 >= Q as u64) as u64;
    (quot & ((1 << DV) - 1)) as u8
}

fn decompress(c: u8) -> u32 {
    ((c as u64 * Q as u64 + (1 << (DV - 1))) >> DV) as u32
}

/// The deterministic KEM encryption of the 256-bit seed m. `sender` says
/// that m is a secret: the sender's own, against the m that decryption
/// with a released key has just recovered.
fn encapsulate(pk: &PublicKey, m: &[u8; 32], sender: bool) -> ([u8; 32], PolyVec, [u8; N]) {
    let k = pk.t.len();
    let parts: [&[u8]; 3] = [b"pqtr/tske/v1/G", m, &pk.digest];
    let mut g = match sender {
        true => Xof::secret(&parts),
        false => Xof::new(&parts),
    };
    let key: [u8; 32] = g.bytes();
    let mut coins = cbd_vec_rank(&mut g, ETA, k);
    let mut r = ntt_vec(&coins);
    let mut e1 = cbd_vec_rank(&mut g, ETA, k);
    let mut e2 = cbd_poly(&mut g, ETA);
    let mut atr_hat = mat_t_vec(&pk.matrix(), &r);
    let mut atr = intt_vec(&atr_hat);
    let u = vec_add(&atr, &e1);
    let mut tr = inner_hat(&pk.t, &r);
    intt(&mut tr);
    let half = Q.div_ceil(2);
    let v = std::array::from_fn(|i| {
        let bit = (m[i / 8] >> (i % 8) & 1) as u32;
        compress(add(add(tr[i], e2[i]), mul(bit, half)))
    });
    // The sender's coins and everything that determines them.
    coins.zeroize();
    r.zeroize();
    e1.zeroize();
    e2.zeroize();
    atr_hat.zeroize();
    atr.zeroize();
    tr.zeroize();
    (key, u, v)
}

fn aad(slot: &Slot, u: &[Poly], v: &[u8; N], ad: &[u8]) -> [u8; 32] {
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
    let mut m: [u8; 32] = Xof::secret(&[b"pqtr/tske/v1/m", entropy]).bytes();
    let (mut key, u, v) = encapsulate(pk, &m, true);
    let body = body::seal(&key, &aad(&pk.slot, &u, &v, ad), msg);
    m.zeroize();
    key.zeroize();
    let body = body.expect("message within the AEAD length limit");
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
    let ct = encrypt_with(pk, msg, ad, &entropy);
    entropy.zeroize();
    ct
}

/// `s` is the released slot key in the coefficient domain.
pub fn decrypt(
    pk: &PublicKey,
    s: &[Poly],
    ct: &Ciphertext,
    ad: &[u8],
) -> Result<Vec<u8>, DecError> {
    if ct.slot != pk.slot {
        return Err(DecError::WrongSlot);
    }
    if ct.u.len() != pk.t.len()
        || s.len() != pk.t.len()
        || flat(&ct.u).any(|x| x >= Q)
        || ct.v.iter().any(|&c| c >= 1 << DV)
    {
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
    let (key, u, v) = encapsulate(pk, &m, false);
    if u != ct.u || v != ct.v {
        return Err(DecError::Reencryption);
    }
    body::open(&key, &aad(&ct.slot, &ct.u, &ct.v, ad), &ct.body).map_err(DecError::Body)
}

/// The error e = t - A s of a candidate key, in the coefficient domain.
pub fn key_error(pk: &PublicKey, s: &[Poly]) -> PolyVec {
    let as_hat = mat_vec(&pk.matrix(), &ntt_vec(s));
    let mut e = vec_sub(&pk.t, &as_hat);
    e.iter_mut().for_each(intt);
    e
}

/// ||(s, t - A s)||^2.
pub fn key_norm2(pk: &PublicKey, s: &[Poly]) -> u64 {
    norm2(flat(s)) + norm2(flat(&key_error(pk, s)))
}

/// The key is short enough that honest ciphertexts decrypt.
pub fn key_valid(pk: &PublicKey, s: &[Poly]) -> bool {
    key_norm2(pk, s) as f64 <= NOISE_CAP * NOISE_CAP
}

#[test]
fn compress_is_the_rounded_quotient() {
    for x in 0..Q {
        let want = (((((x as u64) << DV) + Q as u64 / 2) / Q as u64) & ((1 << DV) - 1)) as u8;
        assert_eq!(compress(x), want, "x = {x}");
    }
}
