//! ML-DSA-65 (FIPS 204) signatures on 32-byte digests, for every crate that
//! needs attributable messages. The caller's context string separates
//! protocols; it must be at most 255 bytes.
use crate::Hash;
use fips204::ml_dsa_65;
use fips204::traits::{KeyGen, SerDes, Signer, Verifier};

pub const SIG_LEN: usize = ml_dsa_65::SIG_LEN;
pub const VK_LEN: usize = ml_dsa_65::PK_LEN;

#[derive(Clone)]
pub struct VerifyKey(ml_dsa_65::PublicKey);

pub struct SigningKey(ml_dsa_65::PrivateKey);

/// Deterministic key pair from a 32-byte secret seed.
pub fn keygen(seed: &[u8; 32]) -> (VerifyKey, SigningKey) {
    let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(seed);
    (VerifyKey(pk), SigningKey(sk))
}

impl SigningKey {
    /// Deterministic signature. Panics if `ctx` is longer than 255 bytes.
    pub fn sign(&self, ctx: &[u8], digest: &Hash) -> Vec<u8> {
        self.0
            .try_sign_with_seed(&[0; 32], digest, ctx)
            .expect("context of at most 255 bytes")
            .to_vec()
    }
}

impl VerifyKey {
    pub fn verify(&self, ctx: &[u8], digest: &Hash, sig: &[u8]) -> bool {
        let Ok(sig) = <[u8; SIG_LEN]>::try_from(sig) else {
            return false;
        };
        self.0.verify(digest, &sig, ctx)
    }

    pub fn bytes(&self) -> [u8; VK_LEN] {
        self.0.clone().into_bytes()
    }

    /// A key received as bytes; None if it is not a valid encoding.
    pub fn from_bytes(bytes: &[u8; VK_LEN]) -> Option<Self> {
        ml_dsa_65::PublicKey::try_from_bytes(*bytes).ok().map(Self)
    }
}

#[test]
fn sign_verify_and_context_separation() {
    let (vk, sk) = keygen(&[7; 32]);
    let (other, _) = keygen(&[8; 32]);
    let d = crate::keccak(&[b"message"]);
    let sig = sk.sign(b"ctx-a", &d);
    assert_eq!(sig.len(), SIG_LEN);
    assert!(vk.verify(b"ctx-a", &d, &sig));
    assert!(!vk.verify(b"ctx-b", &d, &sig));
    assert!(!other.verify(b"ctx-a", &d, &sig));
    assert!(!vk.verify(b"ctx-a", &crate::keccak(&[b"other"]), &sig));
    assert!(!vk.verify(b"ctx-a", &d, &sig[1..]));
    let again = VerifyKey::from_bytes(&vk.bytes()).unwrap();
    assert_eq!(again.bytes(), vk.bytes());
    assert!(again.verify(b"ctx-a", &d, &sig));
}
