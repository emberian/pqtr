//! Signatures come from `pqtr_core::sig` (ML-DSA-65) under this crate's
//! context. Every board post, vote and release is signed; blame is computed
//! from signed messages only.
use pqtr_core::Hash;
pub use pqtr_core::sig::{SIG_LEN, VK_LEN};

const CTX: &[u8] = b"pqtr/tske/v1";

#[derive(Clone)]
pub struct VerifyKey(pqtr_core::sig::VerifyKey);

pub struct SigningKey(pqtr_core::sig::SigningKey);

pub fn keygen(seed: &[u8; 32]) -> (VerifyKey, SigningKey) {
    let (vk, sk) = pqtr_core::sig::keygen(seed);
    (VerifyKey(vk), SigningKey(sk))
}

impl SigningKey {
    pub fn sign(&self, digest: &Hash) -> Vec<u8> {
        self.0.sign(CTX, digest)
    }
}

impl VerifyKey {
    pub fn verify(&self, digest: &Hash, sig: &[u8]) -> bool {
        self.0.verify(CTX, digest, sig)
    }

    pub fn bytes(&self) -> [u8; VK_LEN] {
        self.0.bytes()
    }
}
