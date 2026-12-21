//! Body wire format is commitment || ciphertext || tag.
//! Each key MUST be fresh for one seal. This permits a fixed zero nonce.
use super::shake256;
use chacha20poly1305::{
    ChaCha20Poly1305, KeyInit,
    aead::{Aead, Payload},
};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

pub const OVERHEAD: usize = 48;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    KeyCommitment,
    Authentication,
}

fn commitment(key: &[u8; 32]) -> [u8; 32] {
    let mut out = [0; 32];
    shake256(&[b"pqtr/v1/key-commit", key], &mut out);
    out
}

pub fn seal(key: &[u8; 32], aad: &[u8], msg: &[u8]) -> Result<Vec<u8>, Error> {
    let ciphertext = ChaCha20Poly1305::new(key.into())
        .encrypt(&Default::default(), Payload { msg, aad })
        .map_err(|_| Error::Authentication)?;
    let mut out = Vec::with_capacity(msg.len() + OVERHEAD);
    out.extend(commitment(key));
    out.extend(ciphertext);
    Ok(out)
}

pub fn open(key: &[u8; 32], aad: &[u8], body: &[u8]) -> Result<Vec<u8>, Error> {
    let (claim, msg) = body
        .split_first_chunk::<32>()
        .ok_or(Error::Authentication)?;
    let actual = Zeroizing::new(commitment(key));
    if !bool::from(actual.ct_eq(claim)) {
        return Err(Error::KeyCommitment);
    }
    ChaCha20Poly1305::new(key.into())
        .decrypt(&Default::default(), Payload { msg, aad })
        .map_err(|_| Error::Authentication)
}

#[test]
fn checks_commitment_first() {
    let b = seal(&[3; 32], b"ctx", b"").unwrap();
    assert_eq!(b.len(), OVERHEAD);
    assert_eq!(open(&[4; 32], b"other", &b), Err(Error::KeyCommitment));
    assert_eq!(open(&[3; 32], b"other", &b), Err(Error::Authentication));
    assert_eq!(open(&[3; 32], b"ctx", &b).unwrap(), b"");
}
