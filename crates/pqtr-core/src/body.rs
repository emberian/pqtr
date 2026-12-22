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

/// Seals of many lengths hash to a fixed value. The ChaCha20 backend is chosen
/// by target and build flags (AVX2 or SSE2 on x86, NEON on aarch64 with the
/// workspace's `chacha20_force_neon`, portable otherwise); every one of them
/// must give these bytes.
#[test]
fn seal_transcript_is_fixed() {
    let mut transcript = sha3::Shake256::default();
    let mut msg = vec![0u8; 65_600];
    super::shake256(&[b"seal-transcript/msg"], &mut msg);
    let lengths = (0..=300).chain([511, 512, 513, 1023, 1024, 4103, 65_539, 65_600]);
    for (i, len) in lengths.enumerate() {
        let mut key = [0u8; 32];
        super::shake256(
            &[b"seal-transcript/key", &(i as u64).to_le_bytes()],
            &mut key,
        );
        let body = seal(&key, &(len as u32).to_le_bytes(), &msg[..len]).unwrap();
        sha3::digest::Update::update(&mut transcript, &body);
    }
    let mut digest = [0u8; 32];
    sha3::digest::XofReader::read(
        &mut sha3::digest::ExtendableOutput::finalize_xof(transcript),
        &mut digest,
    );
    let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(
        hex,
        "7aef17b34ac94dd93dc6574e4e8ccd0fb92a48d8477ff99cfc240b24b0a94650"
    );
}
