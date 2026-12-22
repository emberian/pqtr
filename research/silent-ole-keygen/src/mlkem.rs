//! The ML-KEM-768 instance of [`Shape`]: 6,144 signs per key, `s` and `e` by the centred binomial
//! of FIPS 203 (eta = 2), the stored vector `NTT(s)`, the public vector `A NTT(s) + NTT(e)`.
use crate::{protocol::Shape, rng::Hash};
use pqtr_mpc::{
    field::F,
    ring::{self, Matrix},
};
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
};

pub struct MlKem768 {
    matrices: Mutex<BTreeMap<Hash, Arc<Matrix>>>,
}

impl MlKem768 {
    pub fn new() -> Self {
        MlKem768 {
            matrices: Mutex::new(BTreeMap::new()),
        }
    }
    fn matrix(&self, rho: &Hash) -> Arc<Matrix> {
        self.matrices
            .lock()
            .unwrap()
            .entry(*rho)
            .or_insert_with(|| Arc::new(Matrix::expand(*rho)))
            .clone()
    }
}
impl Default for MlKem768 {
    fn default() -> Self {
        Self::new()
    }
}

impl Shape<F> for MlKem768 {
    fn bits(&self) -> usize {
        6144
    }
    fn vals(&self) -> usize {
        1536
    }
    /// A sign is `2 b - 1` for a bit `b`, so `(b0 + b1) - (b2 + b3) = (s0 + s1 - s2 - s3) / 2`.
    fn vals_from_signs(&self, signs: &[F]) -> Vec<F> {
        let half = F(2).inv();
        signs
            .as_chunks::<4>()
            .0
            .iter()
            .map(|s| (s[0] + s[1] - s[2] - s[3]) * half)
            .collect()
    }
    fn stored_from_vals(&self, _: &Hash, vals: &[F]) -> Vec<F> {
        let mut s = vals[..768].to_vec();
        ring::ntt(&mut s);
        s
    }
    fn public_from_vals(&self, rho: &Hash, vals: &[F]) -> Vec<F> {
        let mut se = vals.to_vec();
        self.matrix(rho).apply(&mut se);
        se[768..].to_vec()
    }
}

/// `ek = ByteEncode12(t) || rho`.
pub fn encapsulation_key(rho: &Hash, t_hat: &[F]) -> [u8; 1184] {
    let mut ek = [0u8; 1184];
    ring::encode(t_hat, &mut ek[..1152]);
    ek[1152..].copy_from_slice(rho);
    ek
}

/// `z` as a hash of the key. This prototype shares no randomness for `z`; `pqtr-mpc` derived `z`
/// this way until it took `z` from shared randomness (`pqtr_mpc::release::z_from_shared`).
fn derive_z(ek: &[u8; 1184], s_hat_bytes: &[u8]) -> [u8; 32] {
    let mut z = [0u8; 32];
    pqtr_core::shake256(&[b"pqtr/mpc/v2/z", ek, s_hat_bytes], &mut z);
    z
}

/// `dk = ByteEncode12(s) || ek || H(ek) || z`, with `z` derived from `ek` and `s`.
pub fn decapsulation_key(ek: &[u8; 1184], s_hat: &[F]) -> [u8; 2400] {
    let mut dk = [0u8; 2400];
    ring::encode(s_hat, &mut dk[..1152]);
    dk[1152..2336].copy_from_slice(ek);
    dk[2336..2368].copy_from_slice(&pqtr_core::sha3_256(&[ek]));
    let z = derive_z(ek, &dk[..1152]);
    dk[2368..].copy_from_slice(&z);
    dk
}

/// The toy instance for the exhaustive check: `bits` signs, all secret values; the first is stored
/// and their sum is public. With one sign the public value is zero times the sign, so it says
/// nothing; with two, a public value of zero leaves two secrets possible.
pub struct Toy(pub usize);
impl<F: crate::field::PrimeField> Shape<F> for Toy {
    fn bits(&self) -> usize {
        self.0
    }
    fn vals(&self) -> usize {
        self.0
    }
    fn vals_from_signs(&self, signs: &[F]) -> Vec<F> {
        signs.to_vec()
    }
    fn stored_from_vals(&self, _: &Hash, vals: &[F]) -> Vec<F> {
        vec![vals[0]]
    }
    fn public_from_vals(&self, _: &Hash, vals: &[F]) -> Vec<F> {
        if self.0 == 1 {
            vec![F::ZERO]
        } else {
            vec![vals.iter().fold(F::ZERO, |s, &v| s + v)]
        }
    }
}
