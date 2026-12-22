//! Authenticated batch envelopes for the simulator. Long-term signing keys
//! are independent of the batch seeds opened during an abort.
use crate::rng::{Hash, h256};
use pqtr_core::sig::{self, SigningKey, VerifyKey};

const CTX: &[u8] = b"silent-ole-keygen/1";
pub const SIGNATURE_BITS: u64 = sig::SIG_LEN as u64 * 8;

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
#[repr(u8)]
pub enum Kind {
    Seed,
    Pair,
    ProductCommit,
    Products,
    Zeros,
    Deal,
    Conversion,
    ShareCommit,
    Fingerprint,
    MacCommit,
    Mac,
    Output,
    Release,
}

/// Routing and sequence are implicit in the synchronous schedule.
pub fn digest(session: &Hash, kind: Kind, author: usize, index: usize, body: &[u8]) -> Hash {
    h256(&[
        CTX,
        session,
        &[kind as u8],
        &(author as u64).to_le_bytes(),
        &(index as u64).to_le_bytes(),
        body,
    ])
}

pub(crate) struct Identities {
    pub verify: Vec<VerifyKey>,
    sign: Vec<SigningKey>,
}
impl Identities {
    pub fn new(n: usize) -> Self {
        let (verify, sign) = (0..n)
            .map(|_| {
                let mut seed = [0; 32];
                getrandom::fill(&mut seed).expect("identity key entropy");
                sig::keygen(&seed)
            })
            .unzip();
        Self { verify, sign }
    }
    pub fn sign(&self, author: usize, digest: &Hash) -> Vec<u8> {
        self.sign[author].sign(CTX, digest)
    }
}

pub(crate) fn verify(key: &VerifyKey, digest: &Hash, signature: &[u8]) -> bool {
    key.verify(CTX, digest, signature)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn signatures_bind_route_session_and_body() {
        let ids = Identities::new(2);
        let hash = digest(&[1; 32], Kind::Deal, 0, 1, b"shares");
        let sig = ids.sign(0, &hash);
        assert!(verify(&ids.verify[0], &hash, &sig));
        assert!(!verify(&ids.verify[1], &hash, &sig));
        for altered in [
            digest(&[2; 32], Kind::Deal, 0, 1, b"shares"),
            digest(&[1; 32], Kind::Conversion, 0, 1, b"shares"),
            digest(&[1; 32], Kind::Deal, 1, 1, b"shares"),
            digest(&[1; 32], Kind::Deal, 0, 2, b"shares"),
            digest(&[1; 32], Kind::Deal, 0, 1, b"shifted"),
        ] {
            assert!(!verify(&ids.verify[0], &altered, &sig));
        }
        assert!(!verify(&ids.verify[0], &hash, &sig[..sig.len() - 1]));
    }
}
