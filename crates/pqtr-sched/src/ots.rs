//! One-time hash-based signatures for admission keys: WOTS+C, the
//! Winternitz variant of Hülsing, Kudinov, Ronen and Yogev (SPHINCS+C, §3)
//! in which the signer grinds a salt until the message digest's digits have
//! a fixed sum, so that no checksum chains are signed.
//!
//! Parameters: chain values of n = 24 bytes, w = 256, a 24-byte digest read
//! as 24 base-256 digits, digit sum fixed at 24 · 255 / 2 = 3,060. A
//! signature is the public seed, an 8-byte salt and 24 chain values, 608
//! bytes; verification costs 3,060 chain steps, one digest and one Keccak.
//!
//! Why the fixed sum is the checksum. From a signature for digits d anyone
//! can walk any chain further, so a verifier that accepted any digest
//! would accept every message whose digits are all at least d's. Among
//! digit vectors with one fixed sum, one that is at least d everywhere is
//! d itself. A forger therefore needs another (salt, message) whose digest
//! is d exactly, or must invert a chain step.
//!
//! Every chain step is X(`pqtr/v2/ots-chain` || P || chain || step || x)
//! with the key's public seed P, so chain values of different keys and
//! positions never meet. The 32-byte holder is H(`pqtr/v2/ots-key` || P ||
//! the 24 chain ends): a verifier rebuilds it from the signature and the
//! message and compares, so the public key never travels.
//!
//! One key signs once. [OneTimeKey::sign] consumes the key; a caller that
//! restores the same seed and signs a second message gives up the key.
use crate::{Error, random};
use pqtr_core::{Hash, keccak, shake256, take};
use zeroize::Zeroizing;

/// Bytes per chain value and of the public seed.
const N: usize = 24;
/// Number of chains: a 24-byte digest in base-256 digits.
const CHAINS: usize = 24;
/// The last position of a chain, w − 1.
const TOP: u8 = 255;
/// The fixed digit sum.
pub(crate) const SUM: u32 = CHAINS as u32 * TOP as u32 / 2;

type Value = [u8; N];

fn step(public: &Value, chain: usize, at: u8, x: &Value) -> Value {
    let mut out = [0; N];
    shake256(
        &[b"pqtr/v2/ots-chain", public, &[chain as u8, at], x],
        &mut out,
    );
    out
}

/// Walk chain `chain` from position `from` to position `to`.
fn walk(public: &Value, chain: usize, from: u8, to: u8, x: &Value) -> Value {
    (from..to).fold(*x, |v, at| step(public, chain, at, &v))
}

fn digits(public: &Value, salt: u64, msg: &Hash) -> [u8; CHAINS] {
    let mut d = [0; CHAINS];
    shake256(
        &[b"pqtr/v2/ots-digest", public, &salt.to_le_bytes(), msg],
        &mut d,
    );
    d
}

fn sum(d: &[u8; CHAINS]) -> u32 {
    d.iter().map(|&x| u32::from(x)).sum()
}

fn commit(public: &Value, ends: &[Value; CHAINS]) -> Hash {
    keccak(&[b"pqtr/v2/ots-key", public, ends.as_flattened()])
}

/// A one-time signing key. The holder it commits to is the 32-byte name a
/// ticket is reserved under.
pub struct OneTimeKey {
    seed: Zeroizing<[u8; 32]>,
    public: Value,
}

impl OneTimeKey {
    pub fn generate() -> Result<Self, Error> {
        Ok(Self::from_seed(random()?))
    }

    pub fn from_seed(seed: Zeroizing<[u8; 32]>) -> Self {
        let mut public = [0; N];
        shake256(&[b"pqtr/v2/ots-public-seed", &*seed], &mut public);
        Self { seed, public }
    }

    fn secret(&self, chain: usize) -> Zeroizing<Value> {
        let mut x = Zeroizing::new([0; N]);
        shake256(
            &[b"pqtr/v2/ots-secret", &*self.seed, &[chain as u8]],
            &mut *x,
        );
        x
    }

    /// The commitment to this key's public seed and chain ends. 6,120
    /// chain steps.
    pub fn holder(&self) -> Hash {
        let ends: [Value; CHAINS] =
            std::array::from_fn(|i| walk(&self.public, i, 0, TOP, &self.secret(i)));
        commit(&self.public, &ends)
    }

    /// Sign one 32-byte message, and give up the key.
    pub fn sign(self, msg: &Hash) -> OneTimeSignature {
        let salt = (0u64..)
            .find(|&s| sum(&digits(&self.public, s, msg)) == SUM)
            .expect("a salt with the fixed digit sum");
        self.sign_with(msg, salt)
    }

    /// The chains at the digest's digits for a chosen salt, whatever its
    /// digit sum. Tests use it to make signatures the verifier must refuse.
    pub(crate) fn sign_with(&self, msg: &Hash, salt: u64) -> OneTimeSignature {
        let d = digits(&self.public, salt, msg);
        OneTimeSignature {
            public: self.public,
            salt,
            chains: std::array::from_fn(|i| walk(&self.public, i, 0, d[i], &self.secret(i))),
        }
    }
}

/// A one-time signature: the key's public seed, the salt, and one value
/// per chain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OneTimeSignature {
    pub public: [u8; N],
    pub salt: u64,
    pub chains: [[u8; N]; CHAINS],
}

impl OneTimeSignature {
    pub const LEN: usize = N + 8 + N * CHAINS;

    /// The holder this signature on `msg` commits to, or None if the
    /// digest's digits do not have the fixed sum.
    pub fn holder_for(&self, msg: &Hash) -> Option<Hash> {
        let d = digits(&self.public, self.salt, msg);
        if sum(&d) != SUM {
            return None;
        }
        let ends: [Value; CHAINS] =
            std::array::from_fn(|i| walk(&self.public, i, d[i], TOP, &self.chains[i]));
        Some(commit(&self.public, &ends))
    }

    pub fn verify(&self, holder: &Hash, msg: &Hash) -> bool {
        self.holder_for(msg) == Some(*holder)
    }

    pub fn encode(&self) -> [u8; Self::LEN] {
        let mut out = [0; Self::LEN];
        out[..N].copy_from_slice(&self.public);
        out[N..N + 8].copy_from_slice(&self.salt.to_le_bytes());
        out[N + 8..].copy_from_slice(self.chains.as_flattened());
        out
    }

    pub(crate) fn read(b: &mut &[u8]) -> Option<Self> {
        let public = take(b)?;
        let salt = u64::from_le_bytes(take(b)?);
        let mut chains = [[0; N]; CHAINS];
        for c in &mut chains {
            *c = take(b)?;
        }
        Some(Self {
            public,
            salt,
            chains,
        })
    }

    pub fn decode(mut data: &[u8]) -> Result<Self, Error> {
        Self::read(&mut data)
            .filter(|_| data.is_empty())
            .ok_or(Error::InvalidEncoding)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(b: u8) -> OneTimeKey {
        OneTimeKey::from_seed(Zeroizing::new([b; 32]))
    }

    #[test]
    fn signs_once_and_verifies() {
        let msg = keccak(&[b"cell"]);
        let holder = key(1).holder();
        let sig = key(1).sign(&msg);
        assert_eq!(sum(&digits(&sig.public, sig.salt, &msg)), SUM);
        assert!(sig.verify(&holder, &msg));
        assert_eq!(OneTimeSignature::decode(&sig.encode()).unwrap(), sig);
        assert_eq!(sig.encode().len(), 608);
        assert!(OneTimeSignature::decode(&sig.encode()[1..]).is_err());
        // Another message, another holder, any changed byte.
        assert!(!sig.verify(&holder, &keccak(&[b"other"])));
        assert!(!sig.verify(&key(2).holder(), &msg));
        let wire = sig.encode();
        for i in 0..wire.len() {
            let mut bent = wire;
            bent[i] ^= 1;
            let bent = OneTimeSignature::decode(&bent).unwrap();
            assert!(!bent.verify(&holder, &msg), "byte {i}");
        }
    }

    /// The fixed sum is the checksum: a signature with the right chains for
    /// its own digest, by the key's owner, is still refused when the
    /// digits do not have the fixed sum. Walking one chain of a valid
    /// signature further moves its digit, and is refused too.
    #[test]
    fn digit_sum_is_enforced() {
        let msg = keccak(&[b"cell"]);
        let k = key(3);
        let holder = k.holder();
        let off = (0u64..)
            .find(|&s| sum(&digits(&k.public, s, &msg)) < SUM)
            .unwrap();
        let low = k.sign_with(&msg, off);
        assert_eq!(low.holder_for(&msg), None);
        assert!(!low.verify(&holder, &msg));
        let good = k.sign(&msg);
        assert!(good.verify(&holder, &msg));
        let d = digits(&good.public, good.salt, &msg);
        let i = (0..CHAINS).find(|&i| d[i] < TOP).unwrap();
        let mut pushed = good.clone();
        pushed.chains[i] = step(&good.public, i, d[i], &good.chains[i]);
        assert!(!pushed.verify(&holder, &msg));
    }
}
